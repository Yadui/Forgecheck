import * as cheerio from "cheerio";
import type { ProbeFn, ProbeOptions, TestCase, TestResult } from "../types";

interface HtmlDocument {
  body: string;
  contentType: string;
  $: cheerio.CheerioAPI;
  baseUrl: URL;
}

function buildQuery(searchParams: URLSearchParams): Record<string, string> | undefined {
  const entries = Object.fromEntries(searchParams.entries());
  return Object.keys(entries).length > 0 ? entries : undefined;
}

function toProbeOptions(url: URL): ProbeOptions {
  const query = buildQuery(url.searchParams);
  return {
    path: url.pathname || "/",
    ...(query ? { query } : {}),
  };
}

function resolveUrl(raw: string, baseUrl: URL): URL | null {
  try {
    return new URL(raw, baseUrl);
  } catch {
    return null;
  }
}

function isHttpProtocol(url: URL): boolean {
  return url.protocol === "http:" || url.protocol === "https:";
}

async function loadLandingHtml(
  url: string,
  probe: ProbeFn
): Promise<{ ok: true; doc: HtmlDocument } | { ok: false; result: TestResult }> {
  const resp = await probe();
  if (resp.status >= 400) {
    return {
      ok: false,
      result: {
        status: "info",
        riskLevel: "low",
        message: `Landing page returned ${resp.status}; HTML analysis skipped.`,
      },
    };
  }

  const contentType = resp.headers["content-type"] ?? "";
  if (!/text\/html/i.test(contentType)) {
    return {
      ok: false,
      result: {
        status: "info",
        riskLevel: "low",
        message: "Landing response is not HTML; test skipped.",
      },
    };
  }

  return {
    ok: true,
    doc: {
      body: resp.body,
      contentType,
      $: cheerio.load(resp.body),
      baseUrl: new URL(url),
    },
  };
}

function getAttr($el: cheerio.Cheerio<any>, name: string): string | null {
  const value = $el.attr(name)?.trim();
  return value ? value : null;
}

export const mixedContentTest: TestCase = {
  id: "response.mixed-content",
  name: "Mixed content references",
  description:
    "On HTTPS pages, inspects HTML for subresources or form targets that downgrade to plain HTTP.",
  category: "response-analysis",
  async run({ url, probe }): Promise<TestResult> {
    if (!url.toLowerCase().startsWith("https://")) {
      return {
        status: "info",
        riskLevel: "low",
        message: "Mixed-content analysis skipped for non-HTTPS targets.",
      };
    }

    const html = await loadLandingHtml(url, probe);
    if (!html.ok) return html.result;

    const { $, baseUrl } = html.doc;
    const issues: { kind: string; ref: string }[] = [];
    let activeIssue = false;

    const collect = (selector: string, attr: string, kind: string, active: boolean) => {
      $(selector).each((_, el) => {
        const value = getAttr($(el), attr);
        if (!value || !value.startsWith("http://")) return;
        issues.push({ kind, ref: value });
        activeIssue = activeIssue || active;
      });
    };

    collect("script[src]", "src", "script", true);
    collect("iframe[src]", "src", "iframe", true);
    collect("link[rel='stylesheet'][href]", "href", "stylesheet", true);
    collect("form[action]", "action", "form", true);
    collect("button[formaction], input[formaction]", "formaction", "formaction", true);
    collect("img[src], audio[src], video[src], source[src]", "src", "media", false);

    if (issues.length === 0) {
      return {
        status: "pass",
        riskLevel: "low",
        message: `No insecure HTTP subresources or form targets found on ${baseUrl.hostname}.`,
      };
    }

    return {
      status: "fail",
      riskLevel: activeIssue ? "high" : "medium",
      message: `Found ${issues.length} insecure HTTP reference(s) on an HTTPS page.`,
      details: issues.slice(0, 12).map((issue) => `${issue.kind}: ${issue.ref}`).join("\n"),
      suggestedFix:
        "Serve all scripts, stylesheets, frames, media, and form actions over HTTPS only. Remove hard-coded http:// URLs from templates and CMS content.",
      exploitScenario:
        "A network attacker can tamper with plain-HTTP subresources or form submissions on an otherwise-HTTPS page, injecting malicious JavaScript, swapping payment fields, or capturing credentials before the browser notices.",
    };
  },
};

function looksLikeDirectoryListing(body: string): boolean {
  const strongPatterns = [
    /<title>\s*Index of\b/i,
    /<h1>\s*Index of\b/i,
    /Directory listing for\b/i,
    />\s*Parent Directory\s*</i,
    /href="\?C=N;O=D"/i,
  ];
  const supportingPatterns = [
    /\bLast modified\b/i,
    /\bDescription\b/i,
    /\bParent Directory\b/i,
    /href="\.\.\/"/i,
    /\bSize\b/i,
  ];

  const strongMatches = strongPatterns.filter((pattern) => pattern.test(body)).length;
  const supportingMatches = supportingPatterns.filter((pattern) => pattern.test(body)).length;
  return strongMatches >= 2 || (strongMatches >= 1 && supportingMatches >= 1);
}

export const directoryListingTest: TestCase = {
  id: "response.directory-listing",
  name: "Directory listing exposure",
  description:
    "Probes common asset and upload directories and flags directory indexes using concrete listing signatures.",
  category: "response-analysis",
  async run({ probe }): Promise<TestResult> {
    const candidates = [
      "/assets/",
      "/static/",
      "/uploads/",
      "/files/",
      "/images/",
      "/img/",
      "/js/",
      "/css/",
    ];

    const hits: string[] = [];
    for (const path of candidates) {
      try {
        const resp = await probe({ path });
        const contentType = resp.headers["content-type"] ?? "";
        if (resp.status !== 200 || !/text\/(?:html|plain)/i.test(contentType)) {
          continue;
        }
        if (!looksLikeDirectoryListing(resp.body)) {
          continue;
        }
        hits.push(path);
      } catch {
        // ignore network errors and missing directories
      }
    }

    if (hits.length === 0) {
      return {
        status: "pass",
        riskLevel: "low",
        message: `No directory listings detected across ${candidates.length} common paths.`,
      };
    }

    return {
      status: "warning",
      riskLevel: "medium",
      message: `Directory indexes exposed on ${hits.length} path(s).`,
      details: hits.join("\n"),
      suggestedFix:
        "Disable autoindex / directory browsing at the web server and add explicit deny rules for upload or asset directories that should never be browsable.",
      exploitScenario:
        "Directory listings reveal filenames, release artifacts, uploaded documents, and hidden admin tools. Attackers use the inventory to find backup files, guess unlinked endpoints, and target sensitive content directly.",
    };
  },
};

interface SourceMapHit {
  script: string;
  map: string;
  sources: number;
  embedsSourceContent: boolean;
}

function extractSourceMapReference(body: string): string | null {
  const matches = [...body.matchAll(/sourceMappingURL\s*=\s*([^\s*]+)/g)];
  const raw = matches.at(-1)?.[1]?.trim();
  return raw ?? null;
}

function parseSourceMap(body: string): { sources: number; embedsSourceContent: boolean } | null {
  try {
    const parsed = JSON.parse(body) as {
      version?: unknown;
      sources?: unknown;
      sourcesContent?: unknown;
    };
    if (typeof parsed.version !== "number") return null;
    if (!Array.isArray(parsed.sources) || parsed.sources.length === 0) return null;
    return {
      sources: parsed.sources.length,
      embedsSourceContent: Array.isArray(parsed.sourcesContent) && parsed.sourcesContent.some(Boolean),
    };
  } catch {
    return null;
  }
}

async function probeSourceMap(
  probe: ProbeFn,
  scriptUrl: URL,
  mapUrl: URL
): Promise<SourceMapHit | null> {
  if (mapUrl.origin !== scriptUrl.origin) {
    return null;
  }

  const resp = await probe(toProbeOptions(mapUrl));
  const contentType = resp.headers["content-type"] ?? "";
  if (resp.status !== 200 || /text\/html/i.test(contentType)) {
    return null;
  }

  const parsed = parseSourceMap(resp.body);
  if (!parsed) {
    return null;
  }

  return {
    script: scriptUrl.pathname,
    map: mapUrl.pathname,
    sources: parsed.sources,
    embedsSourceContent: parsed.embedsSourceContent,
  };
}

export const sourceMapExposureTest: TestCase = {
  id: "response.source-maps",
  name: "Source map exposure",
  description:
    "Inspects same-origin JavaScript bundles for accessible production source maps with valid map contents.",
  category: "response-analysis",
  async run({ url, probe }): Promise<TestResult> {
    const html = await loadLandingHtml(url, probe);
    if (!html.ok) return html.result;

    const { $, baseUrl } = html.doc;
    const scriptUrls = new Map<string, URL>();

    $("script[src]").each((_, el) => {
      if (scriptUrls.size >= 6) return;
      const src = getAttr($(el), "src");
      if (!src) return;

      const resolved = resolveUrl(src, baseUrl);
      if (!resolved || resolved.origin !== baseUrl.origin) return;
      if (!/\.(?:[cm]?js)$/i.test(resolved.pathname)) return;

      scriptUrls.set(resolved.toString(), resolved);
    });

    if (scriptUrls.size === 0) {
      return {
        status: "info",
        riskLevel: "low",
        message: "No same-origin JavaScript bundles found on the landing page.",
      };
    }

    const hits: SourceMapHit[] = [];

    for (const scriptUrl of scriptUrls.values()) {
      try {
        const scriptResp = await probe(toProbeOptions(scriptUrl));
        if (scriptResp.status !== 200) continue;

        const candidates: URL[] = [];
        const explicitRef = extractSourceMapReference(scriptResp.body);
        if (explicitRef && !explicitRef.startsWith("data:")) {
          const resolvedMap = resolveUrl(explicitRef, scriptUrl);
          if (resolvedMap) candidates.push(resolvedMap);
        }

        if (/\.(?:[cm]?js)$/i.test(scriptUrl.pathname)) {
          const guessedMap = new URL(
            scriptUrl.pathname.replace(/\.(?:[cm]?js)$/i, (match) => `${match}.map`) + scriptUrl.search,
            scriptUrl
          );
          candidates.push(guessedMap);
        }

        const seen = new Set<string>();
        for (const candidate of candidates) {
          const key = candidate.toString();
          if (seen.has(key)) continue;
          seen.add(key);

          const hit = await probeSourceMap(probe, scriptUrl, candidate);
          if (!hit) continue;
          hits.push(hit);
          break;
        }
      } catch {
        // ignore script fetch failures; only concrete map hits matter
      }
    }

    if (hits.length === 0) {
      return {
        status: "pass",
        riskLevel: "low",
        message: `Inspected ${scriptUrls.size} same-origin JavaScript bundle(s); no accessible source maps found.`,
      };
    }

    const highRisk = hits.some((hit) => hit.embedsSourceContent);
    return {
      status: "warning",
      riskLevel: highRisk ? "high" : "medium",
      message: `Accessible production source maps found for ${hits.length} bundle(s).`,
      details: hits
        .map(
          (hit) =>
            `${hit.script} -> ${hit.map} (${hit.sources} source file(s)${hit.embedsSourceContent ? ", sourcesContent included" : ""})`
        )
        .join("\n"),
      suggestedFix:
        "Disable public production source maps, or publish them only to a private error-tracking service. If you need browser maps, strip sourcesContent before deployment.",
      exploitScenario:
        "Source maps reveal original file names, source structure, and sometimes the full unminified code. Attackers use them to recover hidden routes, client-side secrets, and internal logic that is much harder to infer from minified bundles alone.",
    };
  },
};

export const reverseTabnabbingTest: TestCase = {
  id: "response.reverse-tabnabbing",
  name: "Reverse tabnabbing",
  description:
    "Checks external target=_blank links for rel=noopener or rel=noreferrer.",
  category: "response-analysis",
  async run({ url, probe }): Promise<TestResult> {
    const html = await loadLandingHtml(url, probe);
    if (!html.ok) return html.result;

    const { $, baseUrl } = html.doc;
    const issues: string[] = [];

    $("a[target='_blank'][href]").each((_, el) => {
      const $el = $(el);
      const href = getAttr($el, "href");
      if (!href) return;

      const resolved = resolveUrl(href, baseUrl);
      if (!resolved || !isHttpProtocol(resolved) || resolved.origin === baseUrl.origin) {
        return;
      }

      const rel = (getAttr($el, "rel") ?? "").toLowerCase();
      if (/(^|\s)(noopener|noreferrer)(\s|$)/.test(rel)) {
        return;
      }

      issues.push(resolved.toString());
    });

    if (issues.length === 0) {
      return {
        status: "pass",
        riskLevel: "low",
        message: "No external target=_blank links missing rel=noopener/noreferrer were found.",
      };
    }

    return {
      status: "warning",
      riskLevel: "low",
      message: `Found ${issues.length} external target=_blank link(s) without rel=noopener/noreferrer.`,
      details: issues.slice(0, 12).join("\n"),
      suggestedFix:
        "Add rel=\"noopener noreferrer\" to external links opened with target=\"_blank\".",
      exploitScenario:
        "A newly opened external page can call window.opener.location and replace the original tab with a phishing page that looks identical to the site the user trusted.",
    };
  },
};