import http from "k6/http";
import { check } from "k6";
import { apiHeaders, config, endpointPath } from "./lib/config.js";
import { handleSummary } from "./lib/summary.js";

const settings = config();
let paths;
try {
  paths = JSON.parse(__ENV.PESAGUARD_PERF_TENANT_PATHS || "[]");
} catch {
  throw new Error("PESAGUARD_PERF_TENANT_PATHS must be a JSON array of tenant-scoped read paths");
}
if (!Array.isArray(paths) || paths.length < 1 || paths.length > 100) {
  throw new Error("Provide between 1 and 100 dedicated test-tenant paths");
}
paths = paths.map((path) => endpointPath(path, ""));
const headers = apiHeaders();

export const options = {
  scenarios: {
    tenant_reads: {
      executor: "constant-arrival-rate",
      rate: settings.rate,
      timeUnit: "1s",
      duration: settings.duration,
      preAllocatedVUs: Math.min(settings.maxVus, Math.max(1, settings.rate)),
      maxVUs: settings.maxVus,
    },
  },
  thresholds: {
    http_req_failed: [{ threshold: "rate<0.01", abortOnFail: true, delayAbortEval: "5s" }],
    http_req_duration: [
      { threshold: "p(95)<500", abortOnFail: true, delayAbortEval: "10s" },
      { threshold: "p(99)<1000", abortOnFail: true, delayAbortEval: "10s" },
    ],
  },
};

export default function () {
  const path = paths[(__VU + __ITER) % paths.length];
  const response = http.get(`${settings.baseUrl}${path}`, {
    headers,
    tags: { name: "multi-tenant-read" },
    timeout: "10s",
  });
  check(response, { "test tenant read returns 2xx": (result) => result.status >= 200 && result.status < 300 });
}

export { handleSummary };
