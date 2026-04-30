import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Download,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Info,
  ShieldAlert,
  Wrench,
  FileSearch,
} from "lucide-react";
import type {
  ReportTestEntry,
  RunReport,
  RiskLevel,
  TestStatus,
} from "@/types";

interface ResultsPanelProps {
  report: RunReport | null;
}

function statusBadge(status: TestStatus) {
  switch (status) {
    case "pass": return <Badge variant="success">Pass</Badge>;
    case "fail": return <Badge variant="danger">Fail</Badge>;
    case "warning": return <Badge variant="warning">Warn</Badge>;
    case "info": return <Badge variant="info">Info</Badge>;
  }
}

function riskBadge(risk: RiskLevel) {
  const v = { low: "muted", medium: "warning", high: "danger" } as const;
  return <Badge variant={v[risk]}>Risk · {risk}</Badge>;
}

function StatusIcon({ status }: { status: TestStatus }) {
  const cls = "h-4 w-4 shrink-0";
  switch (status) {
    case "pass": return <CheckCircle2 className={cls + " text-emerald-400"} />;
    case "fail": return <XCircle className={cls + " text-rose-400"} />;
    case "warning": return <AlertTriangle className={cls + " text-amber-400"} />;
    case "info": return <Info className={cls + " text-sky-400"} />;
  }
}

function exportJson(report: RunReport) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "wrl-report-" + report.finishedAt.replace(/[:.]/g, "-") + ".json";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function StatTile({
  label,
  value,
  accent,
}: {
  label: string;
  value: number;
  accent: string;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
      <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
        {label}
      </div>
      <div className={"mt-1 text-3xl font-semibold tabular-nums " + accent}>
        {value}
      </div>
    </div>
  );
}

function SummaryView({ report }: { report: RunReport }) {
  const { summary, durationMs, target, startedAt } = report;
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        <StatTile label="Total" value={summary.total} accent="text-slate-100" />
        <StatTile label="Passed" value={summary.passed} accent="text-emerald-300" />
        <StatTile label="Failed" value={summary.failed} accent="text-rose-300" />
        <StatTile label="Warnings" value={summary.warnings} accent="text-amber-300" />
        <StatTile label="Info" value={summary.info} accent="text-sky-300" />
      </div>
      <dl className="grid gap-2 rounded-lg border border-slate-800 bg-slate-900/40 p-4 text-sm sm:grid-cols-3">
        <div>
          <dt className="text-xs uppercase tracking-wider text-slate-500">Target</dt>
          <dd className="mt-1 break-all font-mono text-slate-200">{target}</dd>
        </div>
        <div>
          <dt className="text-xs uppercase tracking-wider text-slate-500">Started</dt>
          <dd className="mt-1 font-mono text-slate-200">{startedAt}</dd>
        </div>
        <div>
          <dt className="text-xs uppercase tracking-wider text-slate-500">Duration</dt>
          <dd className="mt-1 font-mono text-slate-200">{(durationMs / 1000).toFixed(2)}s</dd>
        </div>
      </dl>
    </div>
  );
}

function DetailRow({ entry, index }: { entry: ReportTestEntry; index: number }) {
  const { result } = entry;
  const accent =
    result.status === "fail"
      ? "border-l-rose-400"
      : result.status === "warning"
        ? "border-l-amber-400"
        : result.status === "pass"
          ? "border-l-emerald-400"
          : "border-l-sky-400";

  return (
    <div className={"rounded-lg border border-slate-800 border-l-2 bg-slate-900/40 p-4 " + accent}>
      <div className="flex items-start gap-3">
        <StatusIcon status={result.status} />
        <div className="flex-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs text-slate-500">
              {String(index + 1).padStart(2, "0")}
            </span>
            <h4 className="text-sm font-semibold text-slate-100">{entry.name}</h4>
            {statusBadge(result.status)}
            {riskBadge(result.riskLevel)}
            <Badge variant="outline">{entry.category}</Badge>
          </div>
          <p className="mt-1.5 text-sm text-slate-400">{entry.description}</p>
          <p className="mt-2 text-sm text-slate-200">{result.message}</p>
          {result.details && (
            <pre className="mt-3 max-h-48 overflow-auto whitespace-pre-wrap rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-400">
              {result.details}
            </pre>
          )}
          {result.exploitScenario && (
            <div className="mt-3 rounded-md border border-rose-400/30 bg-rose-500/5 p-3">
              <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-rose-300">
                <ShieldAlert className="h-3.5 w-3.5" />
                Attack scenario
              </div>
              <p className="text-sm leading-relaxed text-rose-100">{result.exploitScenario}</p>
            </div>
          )}
          {result.suggestedFix && (
            <div className="mt-2 rounded-md border border-emerald-400/30 bg-emerald-500/5 p-3">
              <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-emerald-300">
                <Wrench className="h-3.5 w-3.5" />
                Mitigation
              </div>
              <p className="text-sm leading-relaxed text-emerald-100">{result.suggestedFix}</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function ResultsPanel({ report }: ResultsPanelProps) {
  if (!report) {
    return (
      <div className="rounded-lg border border-dashed border-slate-800 bg-slate-900/30 p-12 text-center">
        <FileSearch className="mx-auto h-6 w-6 text-slate-600" />
        <p className="mt-3 text-sm text-slate-400">Run a scan to see results.</p>
      </div>
    );
  }

  return (
    <section className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-lg font-semibold text-slate-100">Results</h2>
        <Button variant="outline" size="sm" onClick={() => exportJson(report)}>
          <Download className="h-3.5 w-3.5" />
          Export JSON
        </Button>
      </div>
      <Tabs defaultValue="summary">
        <TabsList>
          <TabsTrigger value="summary">Summary</TabsTrigger>
          <TabsTrigger value="logs">Detailed logs</TabsTrigger>
        </TabsList>
        <TabsContent value="summary">
          <SummaryView report={report} />
        </TabsContent>
        <TabsContent value="logs">
          <div className="space-y-3">
            {report.tests.map((t, i) => (
              <DetailRow key={t.id} entry={t} index={i} />
            ))}
          </div>
        </TabsContent>
      </Tabs>
    </section>
  );
}
