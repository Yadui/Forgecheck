import { useEffect, useRef, useState } from "react";
import { UrlInputForm } from "@/components/UrlInputForm";
import { ProgressBar } from "@/components/ProgressBar";
import { ResultsPanel } from "@/components/ResultsPanel";
import { runTests } from "@/api";
import type { RunReport } from "@/types";
import { Shield, AlertCircle } from "lucide-react";

const ASSUMED_TOTAL = 15;

export default function App() {
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [report, setReport] = useState<RunReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const tickRef = useRef<number | null>(null);

  useEffect(() => {
    if (!running) return;
    setProgress(0);
    const start = Date.now();
    tickRef.current = window.setInterval(() => {
      const elapsed = Date.now() - start;
      const target = Math.min(ASSUMED_TOTAL * 0.9, (elapsed / 8000) * ASSUMED_TOTAL);
      setProgress((p) => Math.max(p, Math.floor(target)));
    }, 250);
    return () => {
      if (tickRef.current) window.clearInterval(tickRef.current);
    };
  }, [running]);

  async function handleRun(url: string) {
    setError(null);
    setReport(null);
    setRunning(true);
    try {
      const { report } = await runTests(url);
      setReport(report);
      setProgress(report.tests.length);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
      if (tickRef.current) window.clearInterval(tickRef.current);
    }
  }

  const total = report?.tests.length ?? ASSUMED_TOTAL;
  const current = report ? report.tests.length : progress;

  return (
    <div className="mx-auto flex min-h-full max-w-4xl flex-col gap-8 px-6 py-10">
      <header className="flex items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-widest text-cyan-400">
            <Shield className="h-3.5 w-3.5" />
            Resilience Lab
          </div>
          <h1 className="mt-2 text-3xl font-bold tracking-tight text-slate-50 sm:text-4xl">
            Website Resilience Lab
          </h1>
          <p className="mt-2 max-w-xl text-sm text-slate-400">
            Consent-based reconnaissance for hosts you own or have authorization to test.
            Read-only · non-invasive · rate-limited.
          </p>
        </div>
      </header>

      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-6">
        <div className="space-y-5">
          <UrlInputForm onRun={handleRun} running={running} />
          <ProgressBar running={running} current={current} total={total} />
          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-md border border-rose-400/40 bg-rose-500/10 p-3 text-sm text-rose-200"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}
        </div>
      </section>

      <ResultsPanel report={report} />

      <footer className="border-t border-slate-800 pt-6 text-xs text-slate-500">
        Defensive tooling. Only target systems you own or have written authorization to test.
      </footer>
    </div>
  );
}
