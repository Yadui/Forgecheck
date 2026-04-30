import axios, { AxiosError } from "axios";
import {
  MAX_RESPONSE_BYTES,
  PROBE_DELAY_MS,
  REQUEST_TIMEOUT_MS,
  USER_AGENT,
} from "./config";
import type {
  ProbeFn,
  ProbeOptions,
  ProbeResponse,
  ReportTestEntry,
  RunReport,
  TestCase,
} from "./types";
import { validateTargetUrl } from "./safety";
import { allTests } from "./tests";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Build a rate-limited probe bound to a single target origin. */
function makeProbe(target: string): ProbeFn {
  const origin = new URL(target);
  let lastCallAt = 0;

  return async function probe(opts: ProbeOptions = {}): Promise<ProbeResponse> {
    // Enforce inter-request delay.
    const now = Date.now();
    const wait = Math.max(0, lastCallAt + PROBE_DELAY_MS - now);
    if (wait > 0) await sleep(wait);
    lastCallAt = Date.now();

    const u = new URL(origin.toString());
    if (opts.path) u.pathname = opts.path;
    if (opts.query) {
      for (const [k, v] of Object.entries(opts.query)) {
        u.searchParams.set(k, v);
      }
    }

    // Re-validate before every outbound request — defence in depth against
    // any path/query manipulation that could redirect us off-host.
    const safety = validateTargetUrl(u.toString());
    if (!safety.ok) {
      throw new Error(`probe blocked: ${safety.reason}`);
    }

    const start = Date.now();
    try {
      const resp = await axios.request({
        url: u.toString(),
        method: opts.method ?? "GET",
        headers: {
          "User-Agent": USER_AGENT,
          Accept: "*/*",
          ...(opts.headers ?? {}),
        },
        data: opts.data,
        timeout: REQUEST_TIMEOUT_MS,
        // Read-only: never follow auth, never send cookies. Limit redirects.
        maxRedirects: 2,
        validateStatus: () => true, // we want to inspect any status
        responseType: "text",
        transformResponse: [(d) => d], // keep raw string
        maxContentLength: MAX_RESPONSE_BYTES,
        decompress: true,
      });

      const bodyRaw = typeof resp.data === "string" ? resp.data : String(resp.data ?? "");
      const truncated = bodyRaw.length >= MAX_RESPONSE_BYTES;
      const body = truncated ? bodyRaw.slice(0, MAX_RESPONSE_BYTES) : bodyRaw;

      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(resp.headers ?? {})) {
        headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
      }

      return {
        status: resp.status,
        headers,
        body,
        truncated,
        durationMs: Date.now() - start,
      };
    } catch (err) {
      const ax = err as AxiosError;
      throw new Error(
        `probe error: ${ax.code ?? ""} ${ax.message ?? "unknown"}`.trim()
      );
    }
  };
}

export async function runAllTests(target: string): Promise<RunReport> {
  const startedAt = new Date();
  const probe = makeProbe(target);

  const entries: ReportTestEntry[] = [];

  for (const t of allTests as TestCase[]) {
    try {
      const result = await t.run({ url: target, probe });
      entries.push({
        id: t.id,
        name: t.name,
        description: t.description,
        category: t.category,
        result,
      });
    } catch (err) {
      entries.push({
        id: t.id,
        name: t.name,
        description: t.description,
        category: t.category,
        result: {
          status: "info",
          riskLevel: "low",
          message: "Test could not be executed.",
          details: err instanceof Error ? err.message : String(err),
        },
      });
    }
  }

  const finishedAt = new Date();
  const summary = {
    total: entries.length,
    passed: entries.filter((e) => e.result.status === "pass").length,
    failed: entries.filter((e) => e.result.status === "fail").length,
    warnings: entries.filter((e) => e.result.status === "warning").length,
    info: entries.filter((e) => e.result.status === "info").length,
  };

  return {
    target,
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationMs: finishedAt.getTime() - startedAt.getTime(),
    summary,
    tests: entries,
  };
}
