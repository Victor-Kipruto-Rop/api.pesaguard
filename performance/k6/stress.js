import http from "k6/http";
import { check } from "k6";
import { apiHeaders, config, endpointPath } from "./lib/config.js";
import { handleSummary } from "./lib/summary.js";

const settings = config();
const path = endpointPath(__ENV.PESAGUARD_PERF_PATH, "/livez");
const headers = apiHeaders();
const rates = (__ENV.PESAGUARD_PERF_STAGES || "10,25,50,100")
  .split(",")
  .map((value) => Number(value.trim()));
if (!rates.length || rates.some((rate) => !Number.isInteger(rate) || rate < 1 || rate > settings.maxRps)) {
  throw new Error("Every stress stage must be a positive integer no greater than PESAGUARD_PERF_MAX_RPS");
}
const stageDuration = __ENV.PESAGUARD_PERF_STAGE_DURATION || "30s";
if (!/^[1-9]\d*(s|m)$/.test(stageDuration)) {
  throw new Error("PESAGUARD_PERF_STAGE_DURATION must be a positive duration such as 30s or 5m");
}

export const options = {
  scenarios: {
    stress: {
      executor: "ramping-arrival-rate",
      startRate: rates[0],
      timeUnit: "1s",
      stages: rates.map((target) => ({ target, duration: stageDuration })),
      preAllocatedVUs: Math.min(settings.maxVus, rates[0]),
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
    headers,
    tags: { name: path },
    timeout: "10s",
  });
  check(response, { "stress target responds successfully": (result) => result.status >= 200 && result.status < 300 });
}

export { handleSummary };
