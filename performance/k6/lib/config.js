const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);
const PRODUCTION_HOSTS = new Set([
  "api.pesaguard.co.ke",
  "app.pesaguard.co.ke",
  "pesaguard.co.ke",
  "www.pesaguard.co.ke",
]);

function positiveInteger(name, fallback, maximum) {
  const raw = __ENV[name];
  const value = raw === undefined || raw === "" ? fallback : Number(raw);
  if (!Number.isInteger(value) || value < 1 || value > maximum) {
    throw new Error(`${name} must be an integer between 1 and ${maximum}`);
  }
  return value;
}

export function config() {
  const rawUrl = __ENV.BASE_URL || "http://127.0.0.1:5001";
  const parsed = rawUrl.match(/^(https?):\/\/([^/?#]+)\/?$/i);
  if (!parsed || parsed[2].includes("@")) {
    throw new Error("BASE_URL must be an HTTP(S) origin without credentials, path, query, or fragment");
  }
  const authority = parsed[2];
  const hostMatch = authority.startsWith("[")
    ? authority.match(/^\[([^\]]+)\](?::\d+)?$/)
    : authority.match(/^([A-Za-z0-9.-]+)(?::\d+)?$/);
  if (!hostMatch) {
    throw new Error("BASE_URL has an invalid host or port");
  }

  const host = hostMatch[1].toLowerCase();
  if (PRODUCTION_HOSTS.has(host) || host.endsWith(".pesaguard.co.ke")) {
    throw new Error("Production targets are blocked by the performance test harness");
  }
  const local = LOCAL_HOSTS.has(host);
  if (!local && (parsed[1].toLowerCase() !== "https" || __ENV.PESAGUARD_PERF_ENV !== "staging" || __ENV.PESAGUARD_STAGING_APPROVED !== "true")) {
    throw new Error("Remote targets require HTTPS, PESAGUARD_PERF_ENV=staging, and explicit staging approval");
  }

  const maxRps = positiveInteger("PESAGUARD_PERF_MAX_RPS", 10, 5000);
  const maxVus = positiveInteger("PESAGUARD_PERF_MAX_VUS", 10, 100);
  const rate = positiveInteger("PESAGUARD_PERF_RPS", 10, maxRps);
  const duration = __ENV.PESAGUARD_PERF_DURATION || "30s";
  if (!/^[1-9]\d*(s|m|h)$/.test(duration)) {
    throw new Error("PESAGUARD_PERF_DURATION must be a positive duration such as 30s or 5m");
  }

  return {
    baseUrl: `${parsed[1].toLowerCase()}://${authority}`,
    local,
    maxRps,
    maxVus,
    rate,
    duration,
    release: __ENV.PESAGUARD_RELEASE || "unknown",
    environment: local ? "local" : "staging",
    reportPath: __ENV.PESAGUARD_PERF_REPORT || "performance/reports/k6-summary",
  };
}

export function apiHeaders() {
  const raw = __ENV.PESAGUARD_PERF_HEADERS_JSON || "{}";
  let headers;
  try {
    headers = JSON.parse(raw);
  } catch {
    throw new Error("PESAGUARD_PERF_HEADERS_JSON must be valid JSON");
  }
  if (!headers || typeof headers !== "object" || Array.isArray(headers)) {
    throw new Error("PESAGUARD_PERF_HEADERS_JSON must be a JSON object");
  }
  return headers;
}

export function endpointPath(value, fallback) {
  const path = value || fallback;
  if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//") || /[\r\n?#]/.test(path)) {
    throw new Error("API paths must be relative paths without query parameters or fragments");
  }
  return path;
}
