import http from "k6/http";
import { check } from "k6";
import { apiHeaders, config, endpointPath } from "./lib/config.js";
import { handleSummary } from "./lib/summary.js";

const settings = config();
const path = endpointPath(__ENV.PESAGUARD_PERF_PATH, "/livez");
const duration = __ENV.PESAGUARD_PERF_DURATION || "30m";
if (!/^[1-9]\d*(m|h)$/.test(duration)) {
  throw new Error("Endurance duration must be configured in whole minutes or hours");
}

export const options = {
  scenarios: {
    endurance: {
      executor: "constant-arrival-rate",
      rate: settings.rate,
      timeUnit: "1s",
      duration,
      preAllocatedVUs: Math.min(settings.maxVus, settings.rate),
      maxVUs: settings.maxVus,
    },
  },
  thresholds: {
    http_req_failed: [{ threshold: "rate<0.01", abortOnFail: true, delayAbortEval: "30s" }],
    http_req_duration: [
      { threshold: "p(95)<500", abortOnFail: true, delayAbortEval: "60s" },
      { threshold: "p(99)<1000", abortOnFail: true, delayAbortEval: "60s" },
    ],
  },
};

export default function () {
  const response = http.get(`${settings.baseUrl}${path}`, {
    headers: apiHeaders(),
    tags: { name: path },
    timeout: "10s",
  });
  check(response, { "endurance target responds successfully": (result) => result.status >= 200 && result.status < 300 });
}

export { handleSummary };
