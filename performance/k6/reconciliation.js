import http from "k6/http";
import { check } from "k6";
import { apiHeaders, config, endpointPath } from "./lib/config.js";
import { handleSummary } from "./lib/summary.js";

const settings = config();
const path = endpointPath(
  __ENV.PESAGUARD_PERF_PATH,
  "/api/v1/customers/load-test/transactions",
);
const headers = apiHeaders();

export const options = {
  scenarios: {
    reconciliation_reads: {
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
  const response = http.get(`${settings.baseUrl}${path}`, {
    headers,
    tags: { name: "tenant-transaction-list" },
    timeout: "10s",
  });
  check(response, { "tenant transaction read returns 2xx": (result) => result.status >= 200 && result.status < 300 });
}

export { handleSummary };
