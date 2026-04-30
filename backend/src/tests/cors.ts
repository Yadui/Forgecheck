import type { TestCase, TestResult } from "../types";

/**
 * CORS misconfiguration probe.
 *
 * We send a single GET with a clearly-attacker-shaped Origin header and
 * inspect the Access-Control-* response headers. The dangerous patterns are:
 *   1. ACAO reflects an arbitrary Origin AND ACAC is true → cross-origin
 *      reads of authenticated responses.
 *   2. ACAO is "*" AND ACAC is true → invalid per spec but some servers
 *      send it; browsers reject, but it indicates broken config.
 *   3. ACAO is "null" → trivially forgeable from sandboxed iframes / data:
 *      URLs.
 *
 * We do not actually attempt cross-origin reads — this is a header-only check.
 */
const ATTACKER_ORIGIN = "https://wrl-cors-probe.example";

export const corsMisconfigTest: TestCase = {
  id: "headers.cors-misconfig",
  name: "CORS misconfiguration",
  description:
    "Sends an attacker-shaped Origin header and inspects Access-Control-Allow-Origin / -Credentials for unsafe patterns.",
  category: "headers",
  async run({ probe }): Promise<TestResult> {
    const resp = await probe({
      headers: { Origin: ATTACKER_ORIGIN },
    });

    const acao = resp.headers["access-control-allow-origin"];
    const acac = (resp.headers["access-control-allow-credentials"] ?? "").toLowerCase();

    if (!acao) {
      return {
        status: "info",
        riskLevel: "low",
        message: "No Access-Control-Allow-Origin header — CORS is not enabled on this response.",
      };
    }

    const issues: string[] = [];
    let risk: "low" | "medium" | "high" = "low";

    if (acao === ATTACKER_ORIGIN) {
      issues.push("ACAO reflects an arbitrary Origin");
      risk = acac === "true" ? "high" : "medium";
    }
    if (acao === "*" && acac === "true") {
      issues.push("ACAO=* combined with Allow-Credentials=true (broken config)");
      risk = "high";
    }
    if (acao.toLowerCase() === "null") {
      issues.push("ACAO=null is trivially forgeable from sandboxed contexts");
      risk = acac === "true" ? "high" : "medium";
    }

    if (issues.length === 0) {
      return {
        status: "pass",
        riskLevel: "low",
        message: `CORS configuration looks safe (ACAO=${acao}).`,
      };
    }

    return {
      status: "fail",
      riskLevel: risk,
      message: "Unsafe CORS configuration detected.",
      details: issues.join("\n") + `\nACAO=${acao}, Allow-Credentials=${acac || "(unset)"}`,
      suggestedFix:
        "Maintain an explicit allow-list of trusted origins; never reflect arbitrary Origin values; never pair ACAO=* with credentials; do not allow Origin: null.",
      exploitScenario:
        "If ACAO reflects any origin and credentials are allowed, an attacker hosts a page that fetches authenticated endpoints on this site using the victim's cookies and exfiltrates the response — turning CSRF-style attacks into full data theft.",
    };
  },
};
