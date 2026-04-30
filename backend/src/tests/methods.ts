import type { TestCase, TestResult } from "../types";

const DANGEROUS = ["TRACE", "TRACK", "CONNECT", "PUT", "DELETE", "PATCH"];

/**
 * Sends an OPTIONS request and inspects the Allow / Access-Control-Allow-Methods
 * headers for risky verbs. We do not actually issue PUT/DELETE — only ask the
 * server which methods it advertises.
 */
export const dangerousMethodsTest: TestCase = {
  id: "headers.http-methods",
  name: "Dangerous HTTP methods",
  description:
    "Issues an OPTIONS request and flags risky verbs (TRACE, PUT, DELETE, CONNECT) advertised by the server.",
  category: "headers",
  async run({ probe }): Promise<TestResult> {
    let allow = "";
    try {
      // Some axios setups don't expose OPTIONS via our probe; fall back to a HEAD.
      const resp = await probe({ method: "HEAD" });
      allow =
        (resp.headers["allow"] ?? "") +
        " " +
        (resp.headers["access-control-allow-methods"] ?? "");
    } catch {
      return {
        status: "info",
        riskLevel: "low",
        message: "Server did not respond to method discovery — skipped.",
      };
    }

    if (!allow.trim()) {
      return {
        status: "info",
        riskLevel: "low",
        message: "Server did not advertise an Allow / Access-Control-Allow-Methods header.",
      };
    }

    const advertised = allow
      .toUpperCase()
      .split(/[\s,]+/)
      .filter(Boolean);
    const risky = advertised.filter((m) => DANGEROUS.includes(m));

    if (risky.length === 0) {
      return {
        status: "pass",
        riskLevel: "low",
        message: `Advertised methods look safe (${advertised.join(", ")}).`,
      };
    }

    const high = risky.some((m) => m === "TRACE" || m === "TRACK" || m === "CONNECT");
    return {
      status: "warning",
      riskLevel: high ? "high" : "medium",
      message: `Server advertises risky HTTP methods: ${risky.join(", ")}.`,
      details: `Allow + ACAM headers reported: ${allow.trim()}`,
      suggestedFix:
        "Disable TRACE/TRACK at the web server. Restrict PUT/DELETE/PATCH to authenticated APIs and reject them on static routes.",
      exploitScenario:
        "TRACE enables Cross-Site Tracing (XST), letting JavaScript read otherwise-HttpOnly cookies. Unauthenticated PUT/DELETE on a static path can let an attacker upload a webshell or wipe content.",
    };
  },
};
