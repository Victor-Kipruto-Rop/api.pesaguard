import http from "k6/http";
import { check } from "k6";
import { apiHeaders, config, endpointPath } from "./lib/config.js";
import { handleSummary } from "./lib/summary.js";

const settings = config();
const path = endpointPath(__ENV.PESAGUARD_PERF_PATH, "/api/v1/ingest/safaricom");
const fixturePath = __ENV.PESAGUARD_TRANSACTION_FIXTURE;
if (!fixturePath) {
  throw new Error("PESAGUARD_TRANSACTION_FIXTURE must point to a synthetic provider payload JSON file");
}
const fixture = JSON.parse(open(fixturePath));
if (!fixture || typeof fixture !== "object" || Array.isArray(fixture)) {
  throw new Error("Transaction fixture must be a JSON object");
}
const headers = apiHeaders();
const rate = settings.rate;

function freshPayload(value, iterationId) {
  if (Array.isArray(value)) {
    return value.map((item) => freshPayload(item, iterationId));
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, freshPayload(item, iterationId)]));
  }
  if (value === "{{transaction_id}}") {
    return `PERF-${__VU}-${__ITER}-${iterationId}`;
  }
  if (value === "{{idempotency_key}}") {
    return `perf-${__VU}-${__ITER}-${iterationId}`;
  }
  return value;
}

export const options = {
  scenarios: {
    transaction_ingestion: {
      executor: "constant-arrival-rate",
      rate,
      timeUnit: "1s",
      duration: settings.duration,
      preAllocatedVUs: Math.min(settings.maxVus, Math.max(1, rate)),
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
  const body = JSON.stringify(freshPayload(fixture, `${Date.now()}`));
  const response = http.post(`${settings.baseUrl}${path}`, body, {
    headers: { ...headers, "Content-Type": "application/json" },
    tags: { name: "synthetic-transaction-ingestion" },
    timeout: "10s",
  });
  check(response, { "transaction ingestion returns 2xx": (result) => result.status >= 200 && result.status < 300 });
}

export { handleSummary };
