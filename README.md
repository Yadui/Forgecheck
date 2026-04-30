# Website Resilience Lab

Safe, consent-based testing for **locally hosted or owned** web applications.
This is a **defensive** tool — read-only, non-invasive, rate-limited.

> Only `localhost`, `127.0.0.1`, and explicitly whitelisted domains are allowed.
> No exploitation, no auth bypass, no destructive actions.

## Structure

```
backend/   Node.js + Express + TypeScript test engine
frontend/  React + Vite + TypeScript + Tailwind + shadcn/ui dashboard
```

## Quick start

In two terminals:

```bash
# Terminal 1 — backend (http://localhost:9287)
cd backend
npm install
npm run dev

# Terminal 2 — frontend (http://localhost:4287)
cd frontend
npm install
npm run dev
```

Open http://localhost:4287, enter your owned target URL (e.g. `http://localhost:4500`),
hit **Start Test**, and review the Summary + Detailed Logs tabs.
Use **Export JSON** to save the run.

## Whitelisting extra domains

Edit `backend/src/config.ts` and add hostnames to `ALLOWED_HOSTS`. The default
list contains `localhost` and `127.0.0.1` only.

## Adding tests

Drop a new `TestCase` into `backend/src/tests/` and register it in
`backend/src/tests/index.ts`. The engine is fully pluggable — no core changes
required.
