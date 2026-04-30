import type { ProbeFn, TestCase, TestResult } from "../types";

/**
 * Probes a small list of well-known sensitive paths and reports any that
 * return a 200 with content that actually matches the expected artifact
 * (not just any 200). This is the critical false-positive guard:
 *
 *   - SPAs on Vercel/Netlify/Cloudflare Pages usually have a catch-all
 *     rewrite that returns 200 + index.html for ANY unknown path.
 *   - Generic HTML 404 pages also return 200 in many CMS/static setups.
 *
 * We defeat both by:
 *   1. Fingerprinting the catch-all via two random nonsense paths and
 *      remembering their (status, body-length, body-prefix). Any probe
 *      that matches the fingerprint is discarded.
 *   2. Rejecting hits whose Content-Type is text/html unless the path
 *      genuinely expects HTML (e.g. phpinfo, server-status).
 *   3. Requiring a content signature for every probe — no more "200 = hit".
 *   4. For binary artifacts (.zip, .DS_Store), checking the magic bytes.
 */
interface Probe {
  path: string;
  label: string;
  /** Content sniff — required. Must match for a finding. */
  signature: RegExp | ((body: string, contentType: string) => boolean);
  /** If true, an HTML content-type is acceptable for this artifact. */
  htmlOk?: boolean;
  riskLevel: "low" | "medium" | "high";
}

const DS_STORE_MAGIC = "\x00\x00\x00\x01Bud1"; // .DS_Store header

const PROBES: Probe[] = [
  {
    path: "/.env",
    label: ".env file",
    signature: /(?:^|\n)\s*[A-Z][A-Z0-9_]*\s*=\S/,
    riskLevel: "high",
  },
  {
    path: "/.git/config",
    label: ".git/config",
    signature: /\[core\]|\[remote /,
    riskLevel: "high",
  },
  {
    path: "/.git/HEAD",
    label: ".git/HEAD",
    signature: /^ref:\s*refs\//m,
    riskLevel: "high",
  },
  {
    path: "/.DS_Store",
    label: ".DS_Store",
    signature: (body) => body.startsWith(DS_STORE_MAGIC),
    riskLevel: "medium",
  },
  {
    path: "/.svn/entries",
    label: ".svn/entries",
    // Either the legacy text format ("12\n" + "dir") or the SQLite "wc.db" hint.
    signature: /^\d+\s*\ndir\s*\n/,
    riskLevel: "high",
  },
  {
    path: "/.htaccess",
    label: ".htaccess",
    signature: /RewriteRule|Options\s|AuthType/i,
    riskLevel: "medium",
  },
  {
    path: "/server-status",
    label: "Apache server-status",
    signature: /Apache Server Status/i,
    htmlOk: true,
    riskLevel: "medium",
  },
  {
    path: "/phpinfo.php",
    label: "phpinfo()",
    signature: /<title>phpinfo\(\)<\/title>|PHP Version \d/i,
    htmlOk: true,
    riskLevel: "high",
  },
  {
    path: "/wp-config.php.bak",
    label: "wp-config backup",
    // Must contain real wp-config tokens — not just any 200.
    signature: /DB_NAME|DB_PASSWORD|table_prefix|AUTH_KEY/,
    riskLevel: "high",
  },
  {
    path: "/backup.zip",
    label: "backup.zip",
    // ZIP magic "PK\x03\x04" — anything else (esp. HTML) is a catch-all.
    signature: (body, ct) =>
      body.startsWith("PK\x03\x04") &&
      !/text\/html/i.test(ct),
    riskLevel: "high",
  },
  {
    path: "/config.json",
    label: "config.json",
    signature: (body, ct) =>
      /^application\/json/i.test(ct) && /^\s*[{[]/.test(body),
    riskLevel: "medium",
  },
  {
    path: "/.well-known/security.txt",
    label: "security.txt",
    signature: /(?:^|\n)\s*Contact:\s*\S/i,
    riskLevel: "low", // informational
  },
];

/**
 * Hits two random paths and returns a fingerprint of the catch-all response,
 * if one exists. Any probe whose response matches this fingerprint is a
 * catch-all echo and not a real finding.
 */
async function fingerprintCatchAll(
  probe: ProbeFn
): Promise<{ status: number; len: number; prefix: string } | null> {
  const rand = () =>
    "/__wrl_probe_" + Math.random().toString(36).slice(2, 10) + "_" + Date.now();
  try {
    const a = await probe({ path: rand() });
    const b = await probe({ path: rand() });
    // Catch-all → both random paths return the same status with similar bodies.
    if (a.status !== 200 || b.status !== 200) return null;
    const prefixA = a.body.slice(0, 200);
    const prefixB = b.body.slice(0, 200);
    if (prefixA !== prefixB) return null;
    return { status: a.status, len: a.body.length, prefix: prefixA };
  } catch {
    return null;
  }
}

function looksLikeCatchAll(
  resp: { status: number; body: string },
  fp: { status: number; len: number; prefix: string } | null
): boolean {
  if (!fp) return false;
  if (resp.status !== fp.status) return false;
  // Same prefix is a strong signal of an SPA / catch-all 200.
  if (resp.body.slice(0, 200) === fp.prefix) return true;
  // Or near-identical length (within 5%) — handles minor templating diffs.
  const diff = Math.abs(resp.body.length - fp.len);
  return diff / Math.max(1, fp.len) < 0.05;
}

export const sensitivePathsTest: TestCase = {
  id: "response.sensitive-paths",
  name: "Sensitive path exposure",
  description:
    "Probes a curated list of well-known sensitive paths (.env, .git/config, backup files, debug endpoints) and flags any that return content.",
  category: "response-analysis",
  async run({ probe }): Promise<TestResult> {
    const fp = await fingerprintCatchAll(probe);

    const hits: { label: string; path: string; status: number; risk: Probe["riskLevel"] }[] = [];
    const skipped: string[] = [];
    let highestRisk: "low" | "medium" | "high" = "low";

    for (const p of PROBES) {
      try {
        const resp = await probe({ path: p.path });
        if (resp.status !== 200) continue;
        if (resp.body.length < 4) continue;

        // Discard SPA / catch-all echoes.
        if (looksLikeCatchAll(resp, fp)) {
          skipped.push(`${p.path} (catch-all 200)`);
          continue;
        }

        const ct = resp.headers["content-type"] ?? "";

        // Reject HTML responses for artifacts that should not be HTML.
        if (!p.htmlOk && /text\/html/i.test(ct)) {
          skipped.push(`${p.path} (HTML response, expected non-HTML artifact)`);
          continue;
        }

        const matched =
          typeof p.signature === "function"
            ? p.signature(resp.body, ct)
            : p.signature.test(resp.body);
        if (!matched) {
          skipped.push(`${p.path} (no content signature match)`);
          continue;
        }

        hits.push({ label: p.label, path: p.path, status: resp.status, risk: p.riskLevel });
        if (p.riskLevel === "high") highestRisk = "high";
        else if (p.riskLevel === "medium" && highestRisk !== "high") highestRisk = "medium";
      } catch {
        // network errors are not findings
      }
    }

    if (hits.length === 0) {
      const note = fp
        ? "Site appears to use a catch-all rewrite (SPA / static host); generic 200s were filtered out."
        : undefined;
      return {
        status: "pass",
        riskLevel: "low",
        message: `Probed ${PROBES.length} sensitive paths — none were exposed.`,
        ...(note ? { details: note } : {}),
      };
    }

    // If only security.txt was found, this is informational, not a finding.
    const onlyInfo = hits.every((h) => h.risk === "low");
    if (onlyInfo) {
      return {
        status: "info",
        riskLevel: "low",
        message: "Only informational well-known paths were found.",
        details: hits.map((h) => `${h.path} (${h.label}) → ${h.status}`).join("\n"),
      };
    }

    return {
      status: "fail",
      riskLevel: highestRisk,
      message: `Sensitive paths exposed (${hits.filter((h) => h.risk !== "low").length}).`,
      details: hits.map((h) => `${h.path} (${h.label}) → ${h.status} [${h.risk}]`).join("\n"),
      suggestedFix:
        "Remove the artifacts from the web root, or block them at the reverse proxy (e.g. deny rules for dotfiles, .git, backup extensions). Rotate any credentials that may have been exposed.",
      exploitScenario:
        "An exposed .env or .git directory hands an attacker production database credentials, API keys, and the full source history. From there they pivot to the database, cloud account, or backend services directly — no exploit required.",
    };
  },
};
