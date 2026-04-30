export type RiskLevel = "low" | "medium" | "high";
export type TestStatus = "pass" | "fail" | "warning" | "info";

export interface TestResult {
  status: TestStatus;
  message: string;
  details?: string;
  riskLevel: RiskLevel;
  suggestedFix?: string;
  exploitScenario?: string;
}

export interface ReportTestEntry {
  id: string;
  name: string;
  description: string;
  category:
    | "input"
    | "prompt-injection"
    | "form-validation"
    | "response-analysis"
    | "headers";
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
