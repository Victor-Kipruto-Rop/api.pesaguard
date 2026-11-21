function metricValue(metrics, name, key) {
  const value = metrics[name] && metrics[name].values && metrics[name].values[key];
  return Number.isFinite(value) ? value : null;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);
}

export function handleSummary(data) {
  const metrics = data.metrics || {};
  const requests = metricValue(metrics, "http_reqs", "count") || 0;
  const failedRate = metricValue(metrics, "http_req_failed", "rate");
  const successfulRequests = Math.max(0, Math.round(requests * (1 - (failedRate || 0))));
  const duration = data.state && data.state.testRunDurationMs
    ? data.state.testRunDurationMs / 1000
    : null;
  const thresholdResults = Object.fromEntries(
    Object.entries(metrics)
      .filter(([, metric]) => metric.thresholds && Object.keys(metric.thresholds).length)
      .map(([name, metric]) => [name, metric.thresholds]),
  );
  const hasFailedThreshold = Object.values(thresholdResults)
    .some((thresholds) => Object.values(thresholds).some((result) => result.ok === false));
  const hasThresholds = Object.keys(thresholdResults).length > 0;
  const measured = {
    generated_at: new Date().toISOString(),
    environment: __ENV.PESAGUARD_PERF_ENV || "local",
    release: __ENV.PESAGUARD_RELEASE || "unknown",
    scenario: __ENV.PESAGUARD_PERF_SCENARIO || "configured",
    target_origin: (() => {
      const match = (__ENV.BASE_URL || "http://127.0.0.1:5001").match(/^(https?):\/\/([^/?#]+)\/?$/i);
      return match && !match[2].includes("@")
        ? `${match[1].toLowerCase()}://${match[2]}`
        : "invalid";
    })(),
    duration_seconds: duration,
    target_rps: Number(__ENV.PESAGUARD_PERF_RPS || 10),
    total_requests: requests,
    successful_requests: successfulRequests,
    failed_requests: requests - successfulRequests,
    failed_rate: failedRate,
    achieved_rps: duration && duration > 0 ? requests / duration : null,
    successful_rps: duration && duration > 0 ? successfulRequests / duration : null,
    latency_ms: {
      average: metricValue(metrics, "http_req_duration", "avg"),
      p50: metricValue(metrics, "http_req_duration", "med"),
      p90: metricValue(metrics, "http_req_duration", "p(90)"),
      p95: metricValue(metrics, "http_req_duration", "p(95)"),
      p99: metricValue(metrics, "http_req_duration", "p(99)"),
      maximum: metricValue(metrics, "http_req_duration", "max"),
    },
    max_virtual_users: metricValue(metrics, "vus_max", "max")
      || metricValue(metrics, "vus_max", "value"),
    dropped_iterations: metricValue(metrics, "dropped_iterations", "count") || 0,
    threshold_results: thresholdResults,
    checks: data.root_group && data.root_group.checks ? data.root_group.checks : [],
    resources: {
      cpu: null,
      memory: null,
      database: null,
      redis: null,
      workers: null,
      note: "Not sampled by the k6 process; collect service telemetry separately.",
    },
    result: failedRate === null || !hasThresholds
      ? "NOT VERIFIED"
      : hasFailedThreshold || failedRate >= 0.01 ? "FAILED" : "MEASURED",
  };
  const rows = Object.entries(measured.latency_ms)
    .map(([name, value]) => `<tr><th>${escapeHtml(name)}</th><td>${value === null ? "Not measured" : `${value.toFixed(2)} ms`}</td></tr>`)
    .join("");
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>PesaGuard performance report</title>
<style>body{font:16px system-ui,sans-serif;max-width:900px;margin:3rem auto;padding:0 1rem;color:#17211b}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:.7rem;text-align:left}code{overflow-wrap:anywhere}.note{color:#555}</style>
<h1>PesaGuard performance report</h1><p>${escapeHtml(measured.result)} — ${escapeHtml(measured.environment)} / ${escapeHtml(measured.scenario)}</p>
<dl><dt>Generated</dt><dd>${escapeHtml(measured.generated_at)}</dd><dt>Release</dt><dd>${escapeHtml(measured.release)}</dd>
<dt>Target origin</dt><dd><code>${escapeHtml(measured.target_origin)}</code></dd><dt>Requests</dt><dd>${measured.total_requests}</dd>
<dt>Achieved RPS</dt><dd>${measured.achieved_rps === null ? "Not measured" : measured.achieved_rps.toFixed(2)}</dd>
<dt>Failed request rate</dt><dd>${measured.failed_rate === null ? "Not measured" : `${(measured.failed_rate * 100).toFixed(3)}%`}</dd></dl>
<h2>Latency</h2><table>${rows}</table><p class="note">${escapeHtml(measured.resources.note)}</p>
<p>Measured values are from this run only. Null values were not collected.</p></html>`;
  const prefix = __ENV.PESAGUARD_PERF_REPORT || "performance/reports/k6-summary";
  return {
    stdout: JSON.stringify(measured, null, 2),
    [`${prefix}.json`]: JSON.stringify(measured, null, 2),
    [`${prefix}.html`]: html,
  };
}
