export type RiskLevel = "low" | "medium" | "high";
export type TestStatus = "pass" | "fail" | "warning" | "info";

export interface TestResult {
  status: TestStatus;
  message: string;
  details?: string;
  riskLevel: RiskLevel;
  suggestedFix?: string;
  /** Plain-language description of how an attacker could abuse this finding. */
  exploitScenario?: string;
}

export interface TestCase {
  id: string;
  name: string;
  description: string;
  category:
    | "input"
    | "prompt-injection"
    | "form-validation"
    | "response-analysis"
    | "headers";
  run: (ctx: TestContext) => Promise<TestResult>;
}

export interface TestContext {
  url: string;
  /** Rate-limited fetch helper bound to a single run. */
  probe: ProbeFn;
}

export interface ProbeOptions {
  method?: "GET" | "POST" | "HEAD";
  headers?: Record<string, string>;
  data?: unknown;
  /** Append query parameters to the target URL. */
  query?: Record<string, string>;
  /** Override path (kept on same origin). */
  path?: string;
}

export interface ProbeResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  durationMs: number;
}

export type ProbeFn = (opts?: ProbeOptions) => Promise<ProbeResponse>;

export interface ReportTestEntry {
  id: string;
  name: string;
  description: string;
  category: TestCase["category"];
  result: TestResult;
}

export interface RunReport {
  target: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  summary: {
    total: number;
    passed: number;
    failed: number;
    warnings: number;
    info: number;
  };
  tests: ReportTestEntry[];
}
