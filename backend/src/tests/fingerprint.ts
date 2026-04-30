import type { TestCase, TestResult } from "../types";

const VERSION_RE = /\d+(?:\.\d+){1,3}/;
const FINGERPRINT_HEADERS = [
  "server",
  "x-powered-by",
  "x-aspnet-version",
  "x-aspnetmvc-version",
  "x-generator",
  "x-runtime",
];

/**
 * Detects version-revealing response headers. A bare product name (e.g.
 * "nginx" with no version) is acceptable; a version number is what we flag.
 */
export const serverFingerprintTest: TestCase = {
  id: "headers.server-fingerprint",
  name: "Server fingerprint leakage",
  description:
    "Looks for response headers that reveal exact server, framework, or runtime versions.",
  category: "headers",
  async run({ probe }): Promise<TestResult> {
    const resp = await probe();
    const leaks: string[] = [];
    let highRisk = false;

    for (const h of FINGERPRINT_HEADERS) {
      const v = resp.headers[h];
      if (!v) continue;
      if (h === "x-powered-by" || h === "x-aspnet-version" || h === "x-aspnetmvc-version") {
        leaks.push(`${h}: ${v}`);
        if (VERSION_RE.test(v)) highRisk = true;
        continue;
      }
      if (VERSION_RE.test(v)) {
        leaks.push(`${h}: ${v}`);
      }
    }

    if (leaks.length === 0) {
      return {
        status: "pass",
        riskLevel: "low",
        message: "No version-revealing fingerprint headers detected.",
      };
    }

    return {
      status: "warning",
      riskLevel: highRisk ? "medium" : "low",
      message: `Server reveals version / framework details (${leaks.length}).`,
      details: leaks.join("\n"),
      suggestedFix:
        "Strip or generalise Server / X-Powered-By / X-AspNet-Version at the reverse proxy (e.g. nginx server_tokens off; remove X-Powered-By in app config).",
      exploitScenario:
        "A precise version banner lets an attacker query CVE databases for known exploits matching that exact build, skipping reconnaissance and going straight to a working payload.",
    };
  },
};
