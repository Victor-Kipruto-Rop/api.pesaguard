"""Centralized Sentry and observability bootstrap for PesaGuard.

This module keeps integration optional, privacy-safe, and development-friendly.
It is intentionally lightweight so that Flask routes and background workers can
share a single Sentry initialization contract without making observability a
critical processing dependency.
"""

from __future__ import annotations

import importlib
import logging
import os
import secrets
import time
import atexit
from urllib.parse import urlparse
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

logger = logging.getLogger("pesaguard.observability")

_otel_tracer = None
_otel_initialized = False
_otel_instrumented = False
_otel_exporter_attached = False
_otel_provider = None
_otel_exporter_diagnostic = "endpoint_not_configured"
_otel_shutdown_registered = False
_sentry_initialized = False
_sentry_classification = "not_configured"


def _try_import_first(*module_names: str) -> Any:
    """Import the first available module from the provided candidates."""
    for module_name in module_names:
        try:
            return importlib.import_module(module_name)
        except ImportError:
            continue
    return None


def _instrument_application(app: Any) -> bool:
    """Instrument one ASGI or WSGI application without making it a hard dependency."""
    if app is None:
        return False
    # Try ASGI first; FastAPIInstrumentor instruments incoming requests and W3C
    # context propagation. It raises on unsupported app types, so Flask remains a
    # supported fallback for the webhook receiver.
    fm = _try_import_first("opentelemetry.instrumentation.fastapi")
    fastapi_cls = getattr(fm, "FastAPIInstrumentor", None) if fm else None
    if fastapi_cls is not None:
        try:
            fastapi_cls().instrument_app(app)
            return True
        except Exception:
            logger.debug("FastAPI OTel instrumentation not applicable; trying Flask.", exc_info=True)
    fm = _try_import_first("opentelemetry.instrumentation.flask")
    flask_cls = getattr(fm, "FlaskInstrumentor", None) if fm else None
    if flask_cls is not None:
        try:
            flask_cls().instrument_app(app)
            return True
        except Exception:
            logger.debug("Flask OTel instrumentation skipped.", exc_info=True)
    return False


def init_opentelemetry(app: Any = None, engine: Any = None) -> bool:
    """Initialize the OTel SDK once and instrument ASGI/WSGI and data clients.

    The SDK remains safe to run without an OTLP endpoint: spans are created and
    the structured trace fallback remains available, but spans are not exported.
    Configure OTEL_EXPORTER_OTLP_ENDPOINT to enable actual remote trace export.
    """
    global _otel_tracer, _otel_initialized, _otel_instrumented, _otel_exporter_attached
    global _otel_provider, _otel_exporter_diagnostic, _otel_shutdown_registered
    if _otel_initialized:
        if app is not None:
            _otel_instrumented = _instrument_application(app) or _otel_instrumented
        if engine is not None:
            _otel_instrumented = instrument_sqlalchemy_engine(engine) or _otel_instrumented
        return _otel_tracer is not None

    trace_api = _try_import_first("opentelemetry.trace")
    sdk_trace = _try_import_first("opentelemetry.sdk.trace")
    sdk_resources = _try_import_first("opentelemetry.sdk.resources")
    sdk_export = _try_import_first("opentelemetry.sdk.trace.export")
    if trace_api is None or sdk_trace is None:
        _otel_initialized = True
        _otel_exporter_diagnostic = (
            "sdk_unavailable"
            if (os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") or "").strip()
            else "endpoint_not_configured"
        )
        logger.info("OTel SDK unavailable; using structured trace fallback.")
        return False

    try:
        service_name = os.getenv("OTEL_SERVICE_NAME", "pesaguard")
        attributes = {
            "service.name": service_name,
            "service.version": os.getenv("OTEL_SERVICE_VERSION", os.getenv("PESAGUARD_RELEASE", "unknown")),
            "deployment.environment.name": os.getenv("OTEL_DEPLOYMENT_ENVIRONMENT", _normalized_environment()),
        }
        resource = None
        if sdk_resources is not None:
            try:
                resource = sdk_resources.Resource.create(attributes)
            except Exception:
                logger.debug("OTel resource attributes could not be set.", exc_info=True)

        ratio_raw = os.getenv("OTEL_TRACES_SAMPLER_ARG", "0.10")
        try:
            ratio = max(0.0, min(1.0, float(ratio_raw)))
        except (TypeError, ValueError):
            ratio = 0.10
        sampler = None
        sampler_name = os.getenv("OTEL_TRACES_SAMPLER", "parentbased_traceidratio").lower()
        sampling_api = _try_import_first("opentelemetry.sdk.trace.sampling")
        try:
            if sampling_api is not None:
                if sampler_name in {"always_on", "alwayson"}:
                    sampler = sampling_api.ALWAYS_ON
                elif sampler_name in {"always_off", "alwaysoff"}:
                    sampler = sampling_api.ALWAYS_OFF
                elif sampler_name in {"traceidratio", "trace_id_ratio"}:
                    sampler = sampling_api.TraceIdRatioBased(ratio)
                else:
                    sampler = sampling_api.ParentBased(root=sampling_api.TraceIdRatioBased(ratio))
        except (AttributeError, TypeError):
            sampler = None

        provider_kwargs = {}
        if resource is not None:
            provider_kwargs["resource"] = resource
        if sampler is not None:
            provider_kwargs["sampler"] = sampler
        provider = sdk_trace.TracerProvider(**provider_kwargs)

        endpoint = (os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") or "").strip()
        protocol = (os.getenv("OTEL_EXPORTER_OTLP_PROTOCOL") or "grpc").strip().lower()
        if endpoint and sdk_export is not None:
            endpoint_error = _otel_endpoint_diagnostic(endpoint)
            if endpoint_error:
                _otel_exporter_diagnostic = endpoint_error
                logger.warning("OTLP exporter is disabled because its endpoint configuration is invalid (%s).", endpoint_error)
            elif protocol not in {"grpc", "http/protobuf", "http"}:
                _otel_exporter_diagnostic = "protocol_invalid"
                logger.warning("OTLP exporter is disabled because its protocol is unsupported.")
            elif _normalized_environment() == "production" and not endpoint.lower().startswith("https://"):
                _otel_exporter_diagnostic = "production_endpoint_requires_tls"
                logger.warning("OTLP exporter is disabled because production telemetry requires HTTPS.")
            else:
                exporter_module_name = (
                    "opentelemetry.exporter.otlp.proto.http.trace_exporter"
                    if protocol in {"http/protobuf", "http"}
                    else "opentelemetry.exporter.otlp.proto.grpc.trace_exporter"
                )
                exporter_module = _try_import_first(exporter_module_name)
                exporter_cls = getattr(exporter_module, "OTLPSpanExporter", None) if exporter_module else None
                batch_cls = getattr(sdk_export, "BatchSpanProcessor", None)
                if exporter_cls is None or batch_cls is None:
                    _otel_exporter_diagnostic = "exporter_sdk_unavailable"
                    logger.warning("OTLP exporter is disabled because the configured exporter is unavailable.")
                else:
                    try:
                        timeout = float(os.getenv("OTEL_EXPORTER_OTLP_TIMEOUT", "5"))
                        exporter = exporter_cls(endpoint=endpoint, timeout=max(1.0, timeout))
                        provider.add_span_processor(batch_cls(exporter))
                        _otel_exporter_attached = True
                        _otel_exporter_diagnostic = "configured_delivery_unverified"
                    except Exception as exc:
                        _otel_exporter_diagnostic = "exporter_initialization_failed"
                        logger.warning("OTLP exporter initialization failed (%s).", type(exc).__name__)
        else:
            _otel_exporter_diagnostic = "endpoint_not_configured" if not endpoint else "exporter_sdk_unavailable"
            logger.info("OTel SDK active without an OTLP exporter; spans are not exported.")

        try:
            trace_api.set_tracer_provider(provider)
        except Exception:
            # A provider may already have been installed by a host integration.
            logger.debug("OTel tracer provider was already configured.", exc_info=True)
        _otel_tracer = trace_api.get_tracer(service_name)
        _otel_provider = provider
        if not _otel_shutdown_registered:
            atexit.register(shutdown_opentelemetry)
            _otel_shutdown_registered = True

        done = _instrument_application(app)
        integrations = (
            (("opentelemetry.instrumentation.sqlalchemy", "SQLAlchemyInstrumentor"), engine),
            (("opentelemetry.instrumentation.redis", "RedisInstrumentor"), None),
            (("opentelemetry.instrumentation.requests", "RequestsInstrumentor"), None),
            (("opentelemetry.instrumentation.httpx", "HTTPXClientInstrumentor"), None),
        )
        for (module_name, class_name), target_engine in integrations:
            module = _try_import_first(module_name)
            instrumentor_cls = getattr(module, class_name, None) if module else None
            if instrumentor_cls is None:
                continue
            try:
                instrumentor = instrumentor_cls()
                if class_name == "SQLAlchemyInstrumentor":
                    if target_engine is not None:
                        instrumentor.instrument(engine=target_engine)
                    else:
                        instrumentor.instrument()
                else:
                    instrumentor.instrument()
                done = True
            except Exception:
                logger.debug("%s OTel instrumentation skipped.", class_name, exc_info=True)

        # kafka-python and RQ instrumentors are optional; their package/module names
        # vary between compatible distributions, so retain defensive discovery.
        for module_names, class_names in (
            (("opentelemetry.instrumentation.kafka", "opentelemetry.instrumentation.kafka_python"), ("KafkaInstrumentor",)),
            (("opentelemetry.instrumentation.rq", "opentelemetry_instrumentation_rq"), ("RqInstrumentor", "RQInstrumentor")),
        ):
            module = _try_import_first(*module_names)
            instrumentor_cls = next((getattr(module, name, None) for name in class_names if module and getattr(module, name, None)), None)
            if instrumentor_cls is None:
                continue
            try:
                instrumentor_cls().instrument()
                done = True
            except Exception:
                logger.debug("%s instrumentation skipped.", class_names[0], exc_info=True)

        _otel_instrumented = bool(done)
        _otel_initialized = True
        logger.info(
            "OpenTelemetry initialized: service=%s exporter_attached=%s instrumentation_active=%s protocol=%s",
            service_name, _otel_exporter_attached, _otel_instrumented, protocol,
        )
        return True
    except Exception as exc:
        _otel_initialized = True
        _otel_exporter_diagnostic = "sdk_initialization_failed"
        logger.warning(
            "OTel initialization failed (%s); using structured trace fallback.",
            type(exc).__name__,
        )
        return _otel_tracer is not None


def _otel_endpoint_diagnostic(endpoint: str) -> str | None:
    """Validate an exporter URL without logging its host, query, or credentials."""
    try:
        parsed = urlparse(endpoint)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            return "endpoint_invalid"
        return None
    except ValueError:
        return "endpoint_invalid"


def shutdown_opentelemetry() -> None:
    """Flush telemetry and release exporter resources during graceful shutdown."""
    provider = _otel_provider
    if provider is None:
        return
    force_flush = getattr(provider, "force_flush", None)
    shutdown = getattr(provider, "shutdown", None)
    if not callable(force_flush) and not callable(shutdown):
        return
    try:
        if callable(force_flush):
            force_flush(timeout_millis=5000)
        if callable(shutdown):
            shutdown()
    except Exception as exc:
        logger.warning("OpenTelemetry exporter did not shut down cleanly (%s).", type(exc).__name__)


def otel_status() -> Dict[str, Any]:
    """Return safe runtime diagnostics without exposing exporter credentials."""
    endpoint_configured = bool((os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") or "").strip())
    if not endpoint_configured:
        classification = "not_configured"
    elif _otel_exporter_attached:
        classification = "degraded"
    else:
        classification = "failed"
    return {
        "classification": classification,
        "sdk_initialized": _otel_initialized,
        "sdk_available": _otel_tracer is not None,
        "instrumentation_active": _otel_instrumented,
        "exporter_configured": _otel_exporter_attached,
        "endpoint_configured": endpoint_configured,
        "diagnostic": _otel_exporter_diagnostic,
        "service_name": os.getenv("OTEL_SERVICE_NAME", "pesaguard"),
        "protocol": os.getenv("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
    }



def instrument_sqlalchemy_engine(engine: Any) -> bool:
    """Instrument an engine created after OpenTelemetry bootstrap."""
    try:
        from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor
        SQLAlchemyInstrumentor().instrument(engine=engine)
        return True
    except ImportError:
        return False
    except Exception:
        logger.debug("SQLAlchemy OpenTelemetry instrumentation skipped", exc_info=True)
        return False


def new_trace_id() -> str:
    return secrets.token_hex(16)


def new_span_id() -> str:
    return secrets.token_hex(8)


def build_traceparent(trace_id: str, span_id: str, sampled: bool = True) -> str:
    """Build a W3C `traceparent` header from a 32-hex trace id and 16-hex span id."""
    flags = "01" if sampled else "00"
    return f"00-{trace_id}-{span_id}-{flags}"


def parse_traceparent(header: str) -> Optional[Dict[str, str]]:
    """Parse a W3C `traceparent` header without requiring the OpenTelemetry SDK."""
    if not header:
        return None
    parts = header.strip().split("-")
    if len(parts) != 4:
        return None
    version, trace_id, span_id, flags = parts
    if version != "00":
        return None
    if len(trace_id) != 32 or len(span_id) != 16:
        return None
    if not all(c in "0123456789abcdef" for c in trace_id):
        return None
    if not all(c in "0123456789abcdef" for c in span_id):
        return None
    if len(flags) != 2 or not all(c in "0123456789abcdef" for c in flags):
        return None
    return {
        "version": version,
        "trace_id": trace_id,
        "span_id": span_id,
        "flags": flags,
        "sampled": flags in {"01", "03"},
    }


def inject_trace_context(carrier: Dict[str, str]) -> Dict[str, str]:
    """Inject the active W3C trace context, with a valid fallback when OTel is off.

    When the OpenTelemetry SDK is available this function delegates to the SDK
    propagator. When that path is unavailable or does not populate a traceparent,
    the function falls back to building a valid W3C header from the current
    request context so callers can always rely on traceparent being present.
    """
    if _otel_tracer is not None:
        try:
            from opentelemetry.propagate import inject

            inject(carrier)
            if carrier.get("traceparent"):
                return carrier
            logger.debug(
                "OpenTelemetry trace injection did not populate traceparent; using fallback.",
                exc_info=True,
            )
        except Exception:
            logger.debug(
                "OpenTelemetry trace injection failed; falling back to header build.",
                exc_info=True,
            )
    from logging_utils import get_observability_context

    context = get_observability_context()
    trace_id = context.get("trace_id") or new_trace_id()
    span_id = context.get("span_id") or new_span_id()
    carrier["traceparent"] = build_traceparent(trace_id, span_id)
    return carrier


def extract_trace_context(carrier: Dict[str, str]) -> Optional[Dict[str, str]]:
    """Extract W3C trace context from a carrier (headers/fields).

    Works without the OpenTelemetry SDK installed; when the SDK and a W3C
    propagator are available, the parsed context matches the SDK contract.
    """
    lower_carrier = {str(key).lower(): value for key, value in (carrier or {}).items()}
    traceparent = lower_carrier.get("traceparent")
    if not traceparent:
        return None
    return parse_traceparent(traceparent)


def get_current_trace_context() -> Dict[str, str]:
    """Return the active W3C trace context identifiers for the current execution context."""
    from logging_utils import get_observability_context
    context = get_observability_context()
    trace_id = context.get("trace_id") or new_trace_id()
    span_id = context.get("span_id") or new_span_id()
    traceparent = context.get("traceparent") or build_traceparent(trace_id, span_id)
    return {"trace_id": trace_id, "span_id": span_id, "traceparent": traceparent}


def otel_context_propagation_available() -> bool:
    """True when the OpenTelemetry context propagation API is available.

    Even when this is False, ``inject_trace_context`` and ``extract_trace_context``
    continue to work through the module's W3C traceparent fallback.
    """
    return _try_import_first("opentelemetry.propagate") is not None


def otel_exporter_reachable() -> bool:
    """Return whether an OTLP span exporter was attached during bootstrap.

    This does not probe network reachability. A return value of False means the
    bootstrap did not attach an exporter or the exporter constructor failed.
    """
    return _otel_exporter_attached


@contextmanager
def trace_span(name: str, **fields: Any):
    """Create an OpenTelemetry-compatible trace span with W3C context propagation.

    When the OpenTelemetry SDK is available the span is exported to the configured
    OTLP collector. The optional ``traceparent`` keyword resumes a parent trace from
    an incoming W3C header (e.g. a Kafka message header or HTTP request header) and
    creates a child span so a single trace crosses process boundaries.
    """
    from logging_utils import bind_observability_context, get_observability_context

    context = get_observability_context()
    traceparent = fields.pop("traceparent", None) or context.get("traceparent")
    if not traceparent and context.get("trace_id"):
        # HTTP handlers bind a valid incoming X-Trace-ID directly into the
        # lightweight context. Preserve that trace when a nested span is opened.
        current_trace_id = str(context["trace_id"])
        if len(current_trace_id) == 32 and all(char in "0123456789abcdef" for char in current_trace_id):
            traceparent = build_traceparent(current_trace_id, context.get("span_id") or new_span_id())
    if _otel_tracer is not None:
        parent_context = None
        if traceparent:
            try:
                propagators = _try_import_first(
                    "opentelemetry.propagate", "opentelemetry.trace.propagation"
                )
                extract_fn = getattr(propagators, "extract", None) if propagators else None
                if extract_fn is not None:
                    parent_context = extract_fn({"traceparent": traceparent})
            except Exception:
                logger.debug("Could not extract incoming W3C trace context %s", traceparent, exc_info=True)
        with _otel_tracer.start_as_current_span(name, context=parent_context) as span:
            for key, value in fields.items():
                try:
                    span.set_attribute(key, str(value))
                except Exception:
                    continue
            span_context = span.get_span_context()
            trace_id = f"{span_context.trace_id:032x}"
            span_id = f"{span_context.span_id:016x}"
            bind_observability_context(
                trace_id=trace_id,
                span_id=span_id,
                **({"traceparent": build_traceparent(trace_id, span_id)} if traceparent is not None else {}),
            )
            started = time.perf_counter()
            logger.info(
                "trace_span_started",
                extra={"span_name": name, "span_id": span_id, "trace_id": trace_id, **fields},
            )
            try:
                yield trace_id
            except Exception as exc:
                duration_ms = (time.perf_counter() - started) * 1000
                span.record_exception(exc)
                from opentelemetry.trace import Status, StatusCode
                span.set_status(Status(StatusCode.ERROR, str(exc)))
                logger.exception(
                    "trace_span_failed",
                    extra={
                        "span_name": name,
                        "span_id": span_id,
                        "trace_id": trace_id,
                        "duration_ms": duration_ms,
                        "error_type": type(exc).__name__,
                    },
                )
                raise
            else:
                logger.info(
                    "trace_span_finished",
                    extra={
                        "span_name": name,
                        "span_id": span_id,
                        "trace_id": trace_id,
                        "duration_ms": (time.perf_counter() - started) * 1000,
                    },
                )
        return
    parsed = parse_traceparent(traceparent) if traceparent else None
    trace_id = (parsed or {}).get("trace_id") or context.get("trace_id") or new_trace_id()
    span_id = new_span_id()
    bind_observability_context(
        trace_id=trace_id,
        span_id=span_id,
        **({"traceparent": build_traceparent(trace_id, span_id)} if traceparent is not None else {}),
    )
    started = time.perf_counter()
    logger.info("trace_span_started", extra={"span_name": name, "span_id": span_id, "trace_id": trace_id, **fields})
    try:
        yield trace_id
    except Exception as exc:
        logger.exception(
            "trace_span_failed",
            extra={
                "span_name": name,
                "span_id": span_id,
                "trace_id": trace_id,
                "duration_ms": (time.perf_counter() - started) * 1000,
                "error_type": type(exc).__name__,
            },
        )
        raise
    else:
        logger.info(
            "trace_span_finished",
            extra={
                "span_name": name,
                "span_id": span_id,
                "trace_id": trace_id,
                "duration_ms": (time.perf_counter() - started) * 1000,
            },
        )
def _load_dotenv_file(env_path: str | os.PathLike[str] | None = None) -> None:
    """Compatibility wrapper for the shared backend environment loader."""
    from environment import load_backend_env

    load_backend_env(env_path)


_load_dotenv_file()

try:
    import sentry_sdk
    from sentry_sdk.integrations.flask import FlaskIntegration
    from sentry_sdk.integrations.logging import LoggingIntegration
except ImportError:  # pragma: no cover - dependency optional in local dev
    sentry_sdk = None
    FlaskIntegration = None
    LoggingIntegration = None


_ENVIRONMENT_LOOKUP = {
    "development": "development",
    "dev": "development",
    "staging": "staging",
    "stage": "staging",
    "production": "production",
    "prod": "production",
}


def _normalized_environment() -> str:
    """Return a safe environment label supported by Sentry and project operations."""
    raw = (
        os.getenv("SENTRY_ENVIRONMENT")
        or os.getenv("FLASK_ENV")
        or os.getenv("PESAGUARD_ENVIRONMENT")
        or os.getenv("PESAGUARD_ENV")
        or "development"
    ).lower()
    return _ENVIRONMENT_LOOKUP.get(raw, "development")


def _release_name() -> str:
    """Prefer a CI release or git SHA; otherwise return project-local development label."""
    return (
        os.getenv("SENTRY_RELEASE")
        or os.getenv("PESAGUARD_BUILD_REVISION")
        or os.getenv("RENDER_GIT_COMMIT")
        or os.getenv("GIT_SHA")
        or "pesaguard@local"
    )


def _sample_rate(name: str, default: str) -> float:
    """Parse a float preference safely and clamp it to the [0, 1] range."""
    raw = os.getenv(name, default)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = float(default)
    return max(0.0, min(1.0, value))


def init_sentry(service: str = "webhook", provider: str = "mpesa") -> bool:
    """Initialize Sentry as an optional, privacy-safe dependency.

    Returns True when Sentry is configured and initialized successfully,
    False when no SENTRY_DSN is supplied or the runtime dependency is absent.
    """
    global _sentry_initialized, _sentry_classification
    dsn = (os.getenv("SENTRY_DSN") or "").strip()
    if not dsn:
        _sentry_initialized = False
        _sentry_classification = "not_configured"
        message = "Sentry reporting is disabled because SENTRY_DSN is not configured."
        if _normalized_environment() in {"production", "staging"}:
            logger.warning(message)
        else:
            logger.info(message)
        return False
    if not sentry_sdk or not FlaskIntegration or not LoggingIntegration:
        _sentry_initialized = False
        _sentry_classification = "failed"
        logger.warning("Sentry reporting is unavailable because its SDK integration is not installed.")
        return False
    parsed_dsn = urlparse(dsn)
    project_id = parsed_dsn.path.strip("/").split("/")[-1]
    if (
        parsed_dsn.scheme not in {"http", "https"}
        or not parsed_dsn.hostname
        or not parsed_dsn.username
        or parsed_dsn.password is not None
        or not project_id.isdigit()
        or parsed_dsn.query
        or parsed_dsn.fragment
    ):
        _sentry_initialized = False
        _sentry_classification = "failed"
        logger.warning("Sentry reporting is disabled because SENTRY_DSN is malformed; configure a valid project DSN.")
        return False
    if _normalized_environment() == "production" and parsed_dsn.scheme != "https":
        _sentry_initialized = False
        _sentry_classification = "failed"
        logger.warning("Sentry reporting is disabled because production DSNs must use HTTPS.")
        return False

    try:
        sentry_sdk.init(
            dsn=dsn,
            environment=_normalized_environment(),
            release=_release_name(),
            integrations=[
                FlaskIntegration(),
                LoggingIntegration(level=logging.INFO, event_level=logging.ERROR),
            ],
            traces_sample_rate=_sample_rate("SENTRY_TRACES_SAMPLE_RATE", "0.1"),
            profiles_sample_rate=_sample_rate("SENTRY_PROFILES_SAMPLE_RATE", "0.0"),
            send_default_pii=False,
        )
        sentry_sdk.set_tag("service", service)
        sentry_sdk.set_tag("provider", provider)
        sentry_sdk.set_tag("environment", _normalized_environment())
        sentry_sdk.set_tag("component", "backend")
        _sentry_initialized = True
        _sentry_classification = "healthy"
        logger.info("Sentry initialized for PesaGuard with environment=%s service=%s provider=%s", _normalized_environment(), service, provider)
        return True
    except Exception as exc:
        _sentry_initialized = False
        _sentry_classification = "failed"
        logger.warning("Sentry initialization failed gracefully (%s).", type(exc).__name__)
        return False


def sentry_status() -> Dict[str, Any]:
    """Report Sentry initialization without returning its DSN or authentication key."""
    configured = bool((os.getenv("SENTRY_DSN") or "").strip())
    classification = _sentry_classification
    if configured and not _sentry_initialized and classification == "not_configured":
        classification = "failed"
    return {
        "classification": classification,
        "configured": configured,
        "initialized": _sentry_initialized,
        "environment": _normalized_environment(),
        "release": _release_name(),
    }


def add_sentry_context(operation: str, **context: Any) -> None:
    """Attach safe, non-PII transaction or workflow context to the current Sentry scope."""
    if sentry_sdk is None:
        return
    try:
        tag_key = "operation"
        sentry_sdk.set_tag(tag_key, operation)
        if context:
            safe_context = {
                key: value for key, value in context.items()
                if isinstance(value, (str, int, float, bool, type(None)))
            }
            sentry_sdk.set_context("pesaguard_context", safe_context)
    except Exception:
        logger.debug("Sentry context enrichment skipped safely.", exc_info=True)


def capture_exception(exc: Exception, *, operation: str = "unhandled", extra: Optional[Dict[str, Any]] = None) -> None:
    """Capture a Python exception without exposing financial or secret payloads."""
    if sentry_sdk is None:
        return
    try:
        sentry_sdk.set_tag("operation", operation)
        if extra:
            sentry_sdk.set_context("pesaguard_safe_context", {k: str(v) for k, v in extra.items()})
        sentry_sdk.capture_exception(exc)
    except Exception:
        logger.debug("Sentry exception capture skipped safely.", exc_info=True)


def capture_message(message: str, *, level: str = "info", **tags: Any) -> None:
    """Capture a structured message with only non-sensitive tags."""
    if sentry_sdk is None:
        return
    try:
        for key, value in tags.items():
            if isinstance(key, str) and isinstance(value, str):
                sentry_sdk.set_tag(key, value)
        sentry_sdk.capture_message(message, level=level)
    except Exception:
        logger.debug("Sentry message capture skipped safely.", exc_info=True)
