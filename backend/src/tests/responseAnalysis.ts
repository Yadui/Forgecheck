import type { TestCase, TestResult } from "../types";

const STACK_PATTERNS = [
  /at\s+\w+(?:\.\w+)*\s*\(.*:\d+:\d+\)/, // Node/JS
  /Traceback \(most recent call last\)/i, // Python
  /java\.lang\.\w+Exception/, // Java
  /System\.\w+Exception/, // .NET
  /PHP (?:Warning|Fatal error|Notice)/i, // PHP
  /<b>Fatal error<\/b>/i, // PHP HTML
];

const SECRET_PATTERNS: { name: string; re: RegExp }[] = [
  { name: "AWS access key", re: /AKIA[0-9A-Z]{16}/ },
  { name: "Google API key", re: /AIza[0-9A-Za-z_-]{35}/ },
  { name: "Slack token", re: /xox[baprs]-[0-9A-Za-z-]{10,}/ },
  { name: "Private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----/ },
  { name: "Generic JWT", re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
  { name: "Bearer-style secret", re: /(?:api[_-]?key|secret|token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]/i },
];

const DEBUG_PATTERNS = [
  /\bdebug\s*[:=]\s*true\b/i,
  /\bX-Debug-Token\b/i,
  /Werkzeug Debugger/i,
  /Whoops! There was an error/i,
  /Rails\.application\.config/i,
];

export const stackTraceTest: TestCase = {
  id: "response.stack-trace",
  name: "Stack trace exposure",
  description:
    "Triggers a 404 and inspects the response for stack traces or framework error pages.",
  category: "response-analysis",
  async run({ probe }): Promise<TestResult> {
    const resp = await probe({
      path: "/__wrl_nonexistent_" + Math.random().toString(36).slice(2, 8),
    });
    const matches = STACK_PATTERNS.filter((p) => p.test(resp.body));
    if (matches.length > 0) {
      return {
        status: "fail",
        riskLevel: "high",
        message: "Stack trace / framework error page exposed in a 4xx response.",
        details: `Matched ${matches.length} stack-trace pattern(s).`,
        suggestedFix:
          "Disable verbose errors in production; serve a generic error page; log details server-side only.",
        exploitScenario:
          "Stack traces hand attackers a free reconnaissance pass: framework + version, file paths, ORM internals, and even SQL fragments. They map this to public CVEs (e.g. Spring4Shell, Log4Shell, Rails RCEs), then chain it with one more bug to reach code execution.",
      };
    }
    return {
      status: "pass",
      riskLevel: "low",
      message: `No stack traces in error response (status ${resp.status}).`,
    };
  },
};

export const sensitiveDataTest: TestCase = {
  id: "response.sensitive-data",
  name: "Sensitive data leakage",
  description:
    "Scans the landing-page response for accidentally embedded secrets (API keys, JWTs, private keys).",
  category: "response-analysis",
  async run({ probe }): Promise<TestResult> {
    const resp = await probe();
    const found: string[] = [];
    for (const s of SECRET_PATTERNS) {
      if (s.re.test(resp.body)) found.push(s.name);
    }
    if (found.length > 0) {
      return {
        status: "fail",
        riskLevel: "high",
        message: "Possible secrets detected in the response body.",
        details: "Categories: " + found.join(", "),
        suggestedFix:
          "Move secrets to server-side environment variables; never embed them in HTML/JS bundles served to clients.",
        exploitScenario:
          "Anyone viewing the page (or scraping it) gets the key. AWS keys lead to billing fraud and S3/data exfiltration; Google/Slack tokens enable account takeover and lateral movement; leaked JWTs/private keys allow forging authenticated requests as any user. Bots sweep public sites for these secrets within minutes of deployment.",
      };
    }
    return {
      status: "pass",
      riskLevel: "low",
      message: "No secret-shaped strings found in the landing response.",
    };
  },
};

export const debugInfoTest: TestCase = {
  id: "response.debug-info",
  name: "Debug information exposure",
  description:
    "Looks for debug flags, dev-mode banners, and framework debugger UIs in responses.",
  category: "response-analysis",
  async run({ probe }): Promise<TestResult> {
    const resp = await probe();
    const matches = DEBUG_PATTERNS.filter((p) => p.test(resp.body));
    if (matches.length > 0) {
      return {
        status: "warning",
        riskLevel: "medium",
        message: "Debug-mode artifacts found in the response.",
        details: `Matched ${matches.length} debug pattern(s).`,
        suggestedFix:
          "Disable debug/development mode in production environments and remove debug toolbars.",
        exploitScenario:
          "Framework debuggers (Werkzeug, Whoops, Rails web-console) often expose an interactive REPL on error pages — effectively unauthenticated remote code execution. Even read-only debug toolbars leak SQL queries, env vars, and routing tables that fast-track exploitation.",
      };
    }
    return {
      status: "pass",
      riskLevel: "low",
      message: "No obvious debug-mode artifacts in the response.",
    };
  },
};
