import http from "k6/http";
import { check } from "k6";
import { config, endpointPath } from "./lib/config.js";
import { handleSummary } from "./lib/summary.js";

const settings = config();
if (!settings.local) {
  throw new Error("Synthetic M-Pesa callback load is restricted to local environments");
}
const path = endpointPath(__ENV.PESAGUARD_MPESA_CALLBACK_PATH, "");
const fixturePath = __ENV.PESAGUARD_MPESA_CALLBACK_FIXTURE;
if (!path.startsWith("/webhook/mpesa/") || !fixturePath) {
  throw new Error("Set a local /webhook/mpesa/... path and a synthetic callback fixture");
}
const token = __ENV.PESAGUARD_MPESA_TEST_CALLBACK_TOKEN;
if (!token) {
  throw new Error("PESAGUARD_MPESA_TEST_CALLBACK_TOKEN must be a local test-only callback token");
}
const fixture = JSON.parse(open(fixturePath));
if (!fixture || typeof fixture !== "object" || Array.isArray(fixture)) {
  throw new Error("M-Pesa callback fixture must be a JSON object");
}

export const options = {
  scenarios: {
    duplicate_callback_delivery: {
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
  const response = http.post(
    `${settings.baseUrl}${path}?token=${encodeURIComponent(token)}`,
    JSON.stringify(fixture),
    {
      headers: { "Content-Type": "application/json" },
      tags: { name: "synthetic-mpesa-callback" },
      timeout: "10s",
    },
  );
  check(response, {
    "callback was accepted or idempotently acknowledged": (result) => result.status === 200,
  });
}

export { handleSummary };
