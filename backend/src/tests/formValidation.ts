import * as cheerio from "cheerio";
import type { TestCase, TestResult } from "../types";

/**
 * Static form analysis: parse the landing page, look at any <form> elements,
 * and report on client-side validation hygiene. We do NOT submit the forms.
 */
export const formValidationTest: TestCase = {
  id: "form.client-validation",
  name: "Form validation hygiene",
  description:
    "Inspects HTML forms on the landing page for required attributes and proper input types (no submissions are performed).",
  category: "form-validation",
  async run({ probe }): Promise<TestResult> {
    const resp = await probe();
    if (resp.status >= 400) {
      return {
        status: "info",
        riskLevel: "low",
        message: `Landing page returned ${resp.status}; form analysis skipped.`,
      };
    }
    const ct = resp.headers["content-type"] ?? "";
    if (!/text\/html/i.test(ct)) {
      return {
        status: "info",
        riskLevel: "low",
        message: "Landing response is not HTML; form analysis skipped.",
      };
    }

    const $ = cheerio.load(resp.body);
    const forms = $("form");
    if (forms.length === 0) {
      return {
        status: "info",
        riskLevel: "low",
        message: "No <form> elements found on the landing page.",
      };
    }

    const issues: string[] = [];
    let totalInputs = 0;

    forms.each((_, form) => {
      const $form = $(form);
      $form.find("input, textarea, select").each((__, el) => {
        totalInputs++;
        const $el = $(el);
        const name = $el.attr("name") ?? $el.attr("id") ?? "<unnamed>";
        const type = ($el.attr("type") ?? "text").toLowerCase();
        const required = $el.attr("required") !== undefined;
        const pattern = $el.attr("pattern");
        const min = $el.attr("min");
        const max = $el.attr("max");
        const minLength = $el.attr("minlength");
        const maxLength = $el.attr("maxlength");

        if (
          (name.toLowerCase().includes("email") || type === "email") &&
          type !== "email"
        ) {
          issues.push(
            `Field '${name}' looks like an email but type is '${type}' — use type="email".`
          );
        }
        if (type === "number" && !min && !max) {
          issues.push(`Number field '${name}' has no min/max bounds.`);
        }
        if (type === "text" && !maxLength && !pattern) {
          issues.push(`Text field '${name}' has no maxlength or pattern.`);
        }
        if (
          (name.toLowerCase().includes("password") || type === "password") &&
          !minLength
        ) {
          issues.push(`Password field '${name}' has no minlength.`);
        }
        if (
          (name.toLowerCase() === "email" ||
            name.toLowerCase() === "username" ||
            type === "password") &&
          !required
        ) {
          issues.push(`Field '${name}' is likely required but lacks the 'required' attribute.`);
        }
      });
    });

    if (issues.length === 0) {
      return {
        status: "pass",
        riskLevel: "low",
        message: `Inspected ${forms.length} form(s) / ${totalInputs} field(s) — no obvious validation gaps.`,
      };
    }
    return {
      status: "warning",
      riskLevel: "medium",
      message: `Found ${issues.length} client-side validation issue(s) across ${forms.length} form(s).`,
      details: issues.slice(0, 12).join("\n"),
      suggestedFix:
        "Add required, type, pattern, minlength/maxlength, and min/max attributes — and always re-validate on the server.",
      exploitScenario:
        "Weak client-side validation is a strong signal that the server trusts user input. Attackers bypass the browser entirely (curl/Burp) and submit malformed values — oversized strings, unbounded numbers, malformed emails — to trigger logic flaws, integer overflows, mass-assignment, or stored-XSS via fields the UI never lets you reach.",
    };
  },
};
