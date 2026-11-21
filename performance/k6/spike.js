import http from "k6/http";
import { check } from "k6";
import { apiHeaders, config, endpointPath } from "./lib/config.js";
import { handleSummary } from "./lib/summary.js";

const settings = config();
const baseline = Number(__ENV.PESAGUARD_PERF_BASELINE_RPS || 10);
const spike = Number(__ENV.PESAGUARD_PERF_SPIKE_RPS || 50);
const path = endpointPath(__ENV.PESAGUARD_PERF_PATH, "/livez");
if (![baseline, spike].every((rate) => Number.isInteger(rate) && rate > 0 && rate <= settings.maxRps)) {
  throw new Error("Baseline and spike rates must be positive integers within PESAGUARD_PERF_MAX_RPS");
}
const duration = __ENV.PESAGUARD_PERF_STAGE_DURATION || "30s";
if (!/^[1-9]\d*(s|m)$/.test(duration)) {
  throw new Error("PESAGUARD_PERF_STAGE_DURATION must be a positive duration such as 30s or 5m");
}

export const options = {
  scenarios: {
    spike: {
      executor: "ramping-arrival-rate",
      startRate: baseline,
      timeUnit: "1s",
      stages: [
        { target: baseline, duration },
        { target: spike, duration: "10s" },
        { target: baseline, duration },
      ],
      preAllocatedVUs: Math.min(settings.maxVus, baseline),
      maxVUs: settings.maxVus,
    },
  },
  thresholds: {
    http_req_failed: [{ threshold: "rate<0.01", abortOnFail: true, delayAbortEval: "10s" }],
    http_req_duration: [
      { threshold: "p(95)<500", abortOnFail: true, delayAbortEval: "15s" },
      { threshold: "p(99)<1000", abortOnFail: true, delayAbortEval: "15s" },
    ],
  },
};

export default function () {
  const response = http.get(`${settings.baseUrl}${path}`, {
    headers: apiHeaders(),
    tags: { name: path },
    timeout: "10s",
  });
  check(response, { "spike target responds successfully": (result) => result.status >= 200 && result.status < 300 });
}

export { handleSummary };
