import type { TestCase, TestResult } from "../types";

interface HeaderCheck {
  id: string;
  name: string;
  header: string;
  description: string;
  riskLevel: "low" | "medium" | "high";
  validate?: (value: string) => boolean;
  suggestedFix: string;
}

const CHECKS: HeaderCheck[] = [
  {
    id: "headers.csp",
    name: "Content-Security-Policy",
    header: "content-security-policy",
    description: "Restricts resource origins; first-line defence against XSS.",
    riskLevel: "high",
    suggestedFix:
      "Add a Content-Security-Policy header, e.g. default-src 'self'; script-src 'self'; object-src 'none'.",
  },
  {
    id: "headers.x-frame-options",
    name: "X-Frame-Options",
    header: "x-frame-options",
    description: "Prevents the page from being framed (clickjacking).",
    riskLevel: "medium",
    validate: (v) => /^(deny|sameorigin)$/i.test(v.trim()),
    suggestedFix:
      "Set X-Frame-Options: DENY (or use frame-ancestors in CSP).",
  },
  {
    id: "headers.x-content-type-options",
    name: "X-Content-Type-Options",
    header: "x-content-type-options",
    description: "Disables MIME-type sniffing.",
    riskLevel: "medium",
    validate: (v) => /^nosniff$/i.test(v.trim()),
    suggestedFix: "Set X-Content-Type-Options: nosniff.",
  },
  {
    id: "headers.referrer-policy",
    name: "Referrer-Policy",
    header: "referrer-policy",
    description: "Controls how much referrer info is sent with navigations.",
    riskLevel: "low",
    suggestedFix:
      "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
  },
  {
    id: "headers.permissions-policy",
    name: "Permissions-Policy",
    header: "permissions-policy",
    description:
      "Restricts which browser features (camera, geolocation, etc.) the page may use.",
    riskLevel: "low",
    suggestedFix:
      "Set Permissions-Policy to deny features you don't need, e.g. camera=(), microphone=(), geolocation=().",
  },
  {
    id: "headers.coop",
    name: "Cross-Origin-Opener-Policy",
    header: "cross-origin-opener-policy",
    description:
      "Isolates the browsing context from cross-origin windows, mitigating Spectre and tab-napping.",
    riskLevel: "low",
    validate: (v) => /^(same-origin|same-origin-allow-popups)$/i.test(v.trim()),
    suggestedFix: "Set Cross-Origin-Opener-Policy: same-origin.",
  },
];

function buildResult(missing: string[], weak: string[]): TestResult {
  if (missing.length === 0 && weak.length === 0) {
    return {
      status: "pass",
      riskLevel: "low",
      message: "All checked security headers are present and well-formed.",
    };
  }
  const issues = [
    ...missing.map((m) => `missing: ${m}`),
    ...weak.map((w) => `weak: ${w}`),
  ];
  const risk = missing.includes("Content-Security-Policy") ? "high" : "medium";
  return {
    status: missing.length > 0 ? "fail" : "warning",
    riskLevel: risk,
    message: `Security header issues detected (${issues.length}).`,
    details: issues.join("\n"),
    suggestedFix:
      "Add or strengthen the missing/weak headers above. See per-test suggestions for exact values.",
    exploitScenario:
      "Missing CSP turns any reflected/stored XSS into full account takeover — the injected script can call any origin and exfiltrate tokens. Missing X-Frame-Options enables clickjacking: an attacker iframes the site under a transparent overlay so the victim's clicks perform privileged actions (transfer funds, change settings). Missing X-Content-Type-Options lets uploaded files (e.g. an image) be sniffed as HTML/JS and executed in the victim's browser.",
  };
}

export const securityHeadersTest: TestCase = {
  id: "headers.security",
  name: "Security headers",
  description:
    "Checks for CSP, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy on the landing response.",
  category: "headers",
  async run({ probe }): Promise<TestResult> {
    const resp = await probe();
    const missing: string[] = [];
    const weak: string[] = [];
    for (const c of CHECKS) {
      const v = resp.headers[c.header];
      if (!v) {
        missing.push(c.name);
        continue;
      }
      if (c.validate && !c.validate(v)) {
        weak.push(`${c.name}=${v}`);
      }
    }
    return buildResult(missing, weak);
  },
};

export const cookieFlagsTest: TestCase = {
  id: "headers.cookie-flags",
  name: "Cookie flags",
  description:
    "If the response sets cookies, verify HttpOnly / Secure / SameSite are set.",
  category: "headers",
  async run({ probe }): Promise<TestResult> {
    const resp = await probe();
    const setCookie = resp.headers["set-cookie"];
    if (!setCookie) {
      return {
        status: "info",
        riskLevel: "low",
        message: "No Set-Cookie header on landing response — nothing to inspect.",
      };
    }
    const cookies = setCookie.split(/,(?=[^;]+=)/);
    const issues: string[] = [];
    for (const c of cookies) {
      const name = c.split("=")[0]?.trim() ?? "<cookie>";
      const lc = c.toLowerCase();
      if (!lc.includes("httponly")) issues.push(`${name}: missing HttpOnly`);
      if (!lc.includes("secure")) issues.push(`${name}: missing Secure`);
      if (!/samesite=/.test(lc)) issues.push(`${name}: missing SameSite`);
    }
    if (issues.length === 0) {
      return {
        status: "pass",
        riskLevel: "low",
        message: `Inspected ${cookies.length} cookie(s); flags look healthy.`,
      };
    }
    return {
      status: "warning",
      riskLevel: "medium",
      message: `Cookie flag issues (${issues.length}).`,
      details: issues.join("\n"),
      suggestedFix:
        "Set HttpOnly, Secure, and SameSite=Lax|Strict on session cookies.",
      exploitScenario:
        "Without HttpOnly, an XSS payload reads document.cookie and steals the session in one line. Without Secure, the cookie travels over plain HTTP on any downgrade and can be sniffed on hostile networks. Without SameSite, the cookie is auto-attached to cross-site requests — enabling CSRF that performs state-changing actions as the logged-in victim.",
    };
  },
};
