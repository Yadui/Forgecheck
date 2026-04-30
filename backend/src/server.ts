import express, { type Request, type Response } from "express";
import cors from "cors";
import rateLimit from "express-rate-limit";
import { ALLOWED_HOSTS, RUNS_PER_MINUTE } from "./config";
import { validateTargetUrl } from "./safety";
import { runAllTests } from "./engine";
import { allTests } from "./tests";
import type { RunReport } from "./types";

const app = express();
// Required behind Vercel/other proxies so express-rate-limit reads the real client IP.
app.set("trust proxy", 1);
app.use(cors({ origin: true }));
app.use(express.json({ limit: "32kb" }));

const runLimiter = rateLimit({
  windowMs: 60_000,
  limit: RUNS_PER_MINUTE,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    error: `Rate limit exceeded — max ${RUNS_PER_MINUTE} runs per minute.`,
  },
});

// In-memory run history (most-recent first).
const HISTORY_LIMIT = 50;
const history: { id: string; report: RunReport }[] = [];

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, allowedHosts: ALLOWED_HOSTS });
});

app.get("/api/tests", (_req, res) => {
  res.json(
    allTests.map((t) => ({
      id: t.id,
      name: t.name,
      description: t.description,
      category: t.category,
    }))
  );
});

app.post("/api/run", runLimiter, async (req: Request, res: Response) => {
  const url = String(req.body?.url ?? "");
  const safety = validateTargetUrl(url);
  if (!safety.ok) {
    return res.status(400).json({ error: safety.reason });
  }
  try {
    const report = await runAllTests(safety.normalized!);
    const id = `run_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
    history.unshift({ id, report });
    if (history.length > HISTORY_LIMIT) history.length = HISTORY_LIMIT;
    res.json({ id, report });
  } catch (err) {
    res.status(500).json({
      error: "Test run failed.",
      details: err instanceof Error ? err.message : String(err),
    });
  }
});

app.get("/api/history", (_req, res) => {
  res.json(
    history.map((h) => ({
      id: h.id,
      target: h.report.target,
      finishedAt: h.report.finishedAt,
      summary: h.report.summary,
    }))
  );
});

app.get("/api/history/:id", (req, res) => {
  const entry = history.find((h) => h.id === req.params.id);
  if (!entry) return res.status(404).json({ error: "Not found." });
  res.json(entry.report);
});

export default app;
export { app };

// Only start a listener when run directly (local dev). On Vercel the app is
// imported by api/index.ts and invoked per-request.
if (require.main === module) {
  const PORT = Number(process.env.PORT ?? 9287);
  app.listen(PORT, () => {
    // eslint-disable-next-line no-console
    console.log(`[wrl] backend listening on http://localhost:${PORT}`);
    // eslint-disable-next-line no-console
    console.log(`[wrl] allowed hosts: ${ALLOWED_HOSTS.join(", ")}`);
  });
}
