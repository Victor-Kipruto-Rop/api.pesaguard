import http from "k6/http";
import { check } from "k6";
import { config, endpointPath } from "./lib/config.js";
import { handleSummary } from "./lib/summary.js";

const settings = config();
const path = endpointPath(__ENV.PESAGUARD_PERF_PATH, "/livez");
const rate = settings.rate;

export const options = {
  scenarios: {
    health: {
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
  const response = http.get(`${settings.baseUrl}${path}`, {
    tags: { name: "health-liveness" },
    timeout: "5s",
  });
  check(response, { "liveness responds successfully": (result) => result.status === 200 });
}

export { handleSummary };
