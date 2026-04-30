import { ALLOWED_HOSTS, ALLOWED_PROTOCOLS } from "./config";

export interface SafetyResult {
  ok: boolean;
  reason?: string;
  normalized?: string;
}

/**
 * Validates a user-supplied URL against the safety policy:
 *   - parseable
 *   - http/https only
 *   - hostname is in the whitelist (localhost, 127.0.0.1, ::1, or user-added)
 *
 * NOTE: This is a string/host check. We deliberately do NOT resolve DNS here,
 * because the goal is to keep the surface minimal and fully under operator
 * control via the explicit ALLOWED_HOSTS list.
 */
export function validateTargetUrl(input: string): SafetyResult {
  if (typeof input !== "string" || input.trim().length === 0) {
    return { ok: false, reason: "URL is required." };
  }

  let parsed: URL;
  try {
    parsed = new URL(input.trim());
  } catch {
    return { ok: false, reason: "URL is not parseable." };
  }

  if (!ALLOWED_PROTOCOLS.includes(parsed.protocol as any)) {
    return {
      ok: false,
      reason: `Protocol '${parsed.protocol}' not allowed. Use http or https.`,
    };
  }

  // Strip brackets from IPv6 host like [::1]
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const allow = ALLOWED_HOSTS.map((h) => h.toLowerCase());
  if (!allow.includes("*") && !allow.includes(host)) {
    return {
      ok: false,
      reason: `Host '${host}' is not in the whitelist. Add it to ALLOWED_HOSTS to test it.`,
    };
  }

  // Disallow embedded credentials.
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "URLs with embedded credentials are not allowed." };
  }

  return { ok: true, normalized: parsed.toString() };
}
