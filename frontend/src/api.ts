import type { RunReport } from "./types";

export interface RunResponse {
  id: string;
  report: RunReport;
}

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

export async function runTests(url: string): Promise<RunResponse> {
  const resp = await fetch(`${API_BASE}/api/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data?.error ?? `Request failed (${resp.status})`);
  }
  return data as RunResponse;
}
