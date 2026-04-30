/**
 * Configuration for safety + rate limiting.
 * All targets must resolve to a hostname in ALLOWED_HOSTS.
 */

export const ALLOWED_HOSTS: string[] = [
  "*", // WARNING: wildcard — any host is allowed. Remove for safe defaults.
  "localhost",
  "127.0.0.1",
  "::1",
  "www.lok1.dev",
  // Add user-whitelisted domains below, e.g.:
  // "staging.mycompany.local",
];

/** Allow only http/https schemes. */
export const ALLOWED_PROTOCOLS = ["http:", "https:"] as const;

/** Per-request HTTP timeout (ms). */
export const REQUEST_TIMEOUT_MS = 5000;

/** Minimum delay between outbound HTTP probes during a run (ms). */
export const PROBE_DELAY_MS = 200;

/** Max body size we will inspect for response-analysis tests (bytes). */
export const MAX_RESPONSE_BYTES = 512 * 1024;

/** Identify ourselves so target operators can see who is probing. */
export const USER_AGENT =
  "WebsiteResilienceLab/1.0 (+defensive non-invasive testing)";

/** Maximum test runs per IP per minute. */
export const RUNS_PER_MINUTE = 6;
