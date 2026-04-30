import { cn } from "@/lib/utils";

interface ProgressBarProps {
  running: boolean;
  current: number;
  total: number;
}

export function ProgressBar({ running, current, total }: ProgressBarProps) {
  const pct = total > 0 ? Math.min(100, Math.round((current / total) * 100)) : 0;
  const status = running ? "Running" : pct === 100 ? "Complete" : "Idle";
  const dot = running
    ? "bg-amber-400"
    : pct === 100
      ? "bg-emerald-400"
      : "bg-slate-600";

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-xs">
        <span className="flex items-center gap-2 text-slate-400">
          <span className={cn("h-2 w-2 rounded-full", dot, running && "animate-pulse")} />
          <span className="text-slate-200">{status}</span>
          <span className="text-slate-500">· {current}/{total}</span>
        </span>
        <span className="font-mono tabular-nums text-slate-300">{pct}%</span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
        <div
          className={cn(
            "h-full bg-cyan-400 transition-[width] duration-300",
            running && "animate-pulse"
          )}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}
