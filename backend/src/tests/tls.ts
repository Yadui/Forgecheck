import type { TestCase, TestResult } from "../types";

/**
 * HTTPS enforcement: if the target is HTTPS, verify that an HSTS header is
 * present. If the target is HTTP, flag the lack of transport encryption.
 *
 * We deliberately do not perform an HTTP→HTTPS upgrade probe ourselves —
 * the host whitelist may not include the alternate scheme, and we want to
 * stay strictly on the operator-approved origin.
 */
export const httpsEnforcementTest: TestCase = {
  id: "headers.https-enforcement",
  name: "HTTPS / HSTS enforcement",
  description:
    "Checks that the target is served over HTTPS and advertises a Strict-Transport-Security policy.",
  category: "headers",
  async run({ url, probe }): Promise<TestResult> {
    const isHttps = url.toLowerCase().startsWith("https://");
    const resp = await probe();

    if (!isHttps) {
      return {
        status: "fail",
        riskLevel: "high",
        message: "Target is served over plain HTTP.",
        details:
          "Traffic between users and this site is not encrypted; credentials, cookies, and tokens are exposed on the wire.",
        suggestedFix:
          "Serve the site over HTTPS only and 301-redirect HTTP requests to HTTPS. Issue a certificate (e.g. via Let's Encrypt).",
        exploitScenario:
          "An attacker on the same Wi-Fi or upstream network passively reads session cookies and form data, or actively rewrites responses to inject malicious JavaScript (a classic SSL-stripping / coffee-shop attack).",
      };
    }

    const hsts = resp.headers["strict-transport-security"];
    if (!hsts) {
      return {
        status: "fail",
        riskLevel: "high",
        message: "HTTPS is in use but no Strict-Transport-Security header is set.",
        suggestedFix:
          "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains. Consider preloading once stable.",
        exploitScenario:
          "Without HSTS, a user's first visit can be downgraded to HTTP by a network attacker, who then strips the redirect and observes or modifies all traffic before the browser ever locks the site to HTTPS.",
      };
    }

    const m = /max-age\s*=\s*(\d+)/i.exec(hsts);
    const maxAge = m ? parseInt(m[1], 10) : 0;
    if (maxAge < 15552000) {
      // 180 days — common minimum recommendation
      return {
        status: "warning",
        riskLevel: "medium",
        message: `HSTS present but max-age is short (${maxAge}s).`,
        details: `Header value: ${hsts}`,
        suggestedFix:
          "Increase HSTS max-age to at least 15552000 (180 days), ideally 31536000 (1 year), and add includeSubDomains.",
      };
    }

    return {
      status: "pass",
      riskLevel: "low",
      message: `HTTPS in use with HSTS max-age=${maxAge}.`,
    };
  },
};
