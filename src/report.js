/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */

import path from "node:path";
import { resolveScanPath } from "./read-file.js";
import { display, terminalSafeJson } from "./review.js";
import { coverageFor } from "./coverage.js";
import { color, severityColor } from "./colors.js";
import { worstSeverity } from "./scanner.js";
import { countSiteRoles, SITE_ROLES } from "./site.js";
import { countVerdicts, topSeverity, verdictFor } from "./severity.js";

const GLYPH = {
  critical: "✕", // x
  high: "▲", // triangle
  medium: "◆", // diamond
  low: "○" // circle
};

function human(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

function seconds(ms) {
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

export function banner() {
  const mark = color.brand(color.bold("JaySift"));
  return `${color.brand("▓▓")} ${mark} ${color.dim("website file review by JayHackPro®")}`;
}

const files = (n) => `${display(n)} file${n === 1 ? "" : "s"}`;

// Keep private parent directories out of terminal logs. Distinguish repeated
// names across separate targets without exposing the target names themselves.
function pathLabels(targets = []) {
  // Scan records use the physical path, so label from the same one.
  const physical = (file) => {
    try {
      return resolveScanPath(file);
    } catch {
      return path.resolve(file);
    }
  };
  const roots = new Map();
  for (const [index, target] of targets.entries()) {
    const root = physical(target);
    if (!roots.has(root)) roots.set(root, index + 1);
  }
  return (file, site = false) => {
    const full = physical(file);
    for (let root = full; ; root = path.dirname(root)) {
      const number = roots.get(root);
      if (!number) {
        if (root === path.dirname(root)) break;
        continue;
      }
      const rel = path.relative(root, full);
      const label = rel || (site ? "." : path.basename(full));
      return display(roots.size > 1 ? `[target ${number}] ${label}` : label);
    }
    return site ? "an enclosing folder" : display(path.basename(full));
  };
}

function siteVersion(version) {
  return typeof version === "string" && /^\d{1,3}(?:\.\d{1,3}){1,3}$/.test(version) ? version : null;
}

/** Keep scope visible even in a one-line log. */
export function summaryLine(result) {
  const { status } = coverageFor(result);
  const prefix = status === "scanned" ? "" : status === "limited" ? "Limited scan. " : "Incomplete scan. ";
  const n = result.stats.scanned;
  if (!n) return prefix + "No files were scanned.";
  const records = result.flagged || result.infected;
  const found = records.length ? files(records.length) + " flagged"
    : result.stats.filteredFindings ? "No findings met the severity threshold" : "No matching findings";
  return prefix + found + " in " + files(n) + " scanned.";
}

/**
 * Format a full human report as a string.
 *
 * @param {object} result   from scan()
 * @param {object} [opts]
 * @param {boolean} [opts.verbose]   include private code snippets
 */
export function formatHuman(result, opts = {}) {
  const out = [];
  const records = result.flagged || result.infected;
  const coverage = coverageFor(result);
  const label = pathLabels(result.targets);
  out.push("");
  if (opts.header !== false) {
    out.push("  " + banner());
    out.push("");
  }
  out.push(
    "  " +
      color.dim(
        `Scanned ${files(result.stats.scanned)} (${display(human(result.stats.bytes))}) in ${display(seconds(result.durationMs))}`
      )
  );

  if (coverage.status !== "scanned") {
    out.push("  " + color.yellow(coverage.status === "limited" ? "Limited scan" : "Incomplete scan"));
    for (const reason of coverage.reasons) out.push("  " + reason);
    if (result.skippedDirNames?.length) {
      out.push("  Excluded folders: " + result.skippedDirNames.map(display).join(", "));
    }
    const { count = 0, paths = [] } = result.unfinished ?? {};
    if (count) {
      out.push("  Not fully scanned. Scan these separately:");
      for (const item of paths) out.push("    " + label(item, true));
      if (count > paths.length) out.push("    and " + display(count - paths.length) + " more");
    }
  }
  if (Number.isSafeInteger(result.stats.duplicates) && result.stats.duplicates > 0) {
    const n = result.stats.duplicates;
    out.push("  Already checked " + n + (n === 1 ? " repeated path." : " repeated paths."));
  }
  for (const site of result.sites || []) {
    const version = siteVersion(site.version);
    const v = version ? `WordPress ${version}` : "WordPress (version unknown)";
    out.push("  " + color.dim(`${v} at ${label(site.root, true)}`));
  }
  out.push("");

  if (!records.length) {
    if (result.stats.filteredFindings) out.push("  No findings met the severity threshold.");
    else if (result.stats.scanned) out.push("  No matching findings in the files scanned.");
    out.push("  A file scan cannot establish that a website is safe.");
    return out.join("\n") + "\n";
  }

  for (const record of records) {
    const worst = topSeverity(record.findings) || "unknown";
    const paint = severityColor(worst);
    const site = record.site ? color.dim(` [wordpress ${display(record.site.role)}]`) : "";
    out.push("  " + paint(color.bold(worst.toUpperCase().padEnd(9))) + color.bold(label(record.path)) + site);

    for (const f of record.findings) {
      const g = severityColor(f.severity)(GLYPH[f.severity] || "•");
      const where = f.line ? color.dim(`:${display(f.line)}`) : "";
      const count = f.matches && f.matches > 1 ? color.dim(` (${display(f.matches)}${f.matchesCapped ? " or more" : ""} hits)`) : "";
      out.push(`     ${g} ${display(f.name)}${where}${count}`);
      out.push(`       ${color.dim(display(f.description))}`);
      if (opts.verbose === true && f.evidence) out.push(`       ${color.gray("> " + display(f.evidence))}`);
      if (opts.verbose === true) {
        out.push(`       ${color.dim("rule " + display(f.id))}`);
        for (const ref of f.references || []) out.push(`       ${color.dim("see " + display(ref))}`);
      }
    }
    out.push("");
  }

  out.push("  " + color.bold("Findings by severity"));
  out.push(
    "  " +
      [
        severityColor("critical")(`critical ${display(result.countsBySeverity.critical || 0)}`),
        severityColor("high")(`high ${display(result.countsBySeverity.high || 0)}`),
        severityColor("medium")(`medium ${display(result.countsBySeverity.medium || 0)}`),
        severityColor("low")(`low ${display(result.countsBySeverity.low || 0)}`)
      ].join("   ")
  );
  const { likelyMalicious, review } = countVerdicts(records);
  out.push(
    "  " +
      color.dim(
        `${likelyMalicious} high priority, ${review} for review, ${display(result.stats.clean)} without a matching finding` +
          (result.stats.filteredFiles ? `, ${display(result.stats.filteredFiles)} hidden by the severity filter` : "")
      )
  );
  out.push("  A match alone cannot confirm an infection. Compare flagged files with a trusted copy of the same release.");
  out.push("");

  const roles = countSiteRoles(records);
  const siteFiles = SITE_ROLES.reduce((n, role) => n + (roles[role] || 0), 0);
  if (siteFiles) {
    const breakdown = SITE_ROLES.filter((r) => roles[r]).map((r) => `${roles[r]} ${r}`).join(", ");
    out.push("  " + color.yellow(color.bold(`${siteFiles} flagged file${siteFiles === 1 ? " is" : "s are"} in this WordPress site's folders`)) + color.dim(` (${breakdown})`));
    out.push("  Moving a required file can take your site offline. Ask the maintainer to review it first.");
    out.push("");
  }

  return out.join("\n");
}

/** A stable, machine-readable object for --json output and CI pipelines. */
export function toJson(result, extra = {}) {
  const records = result.flagged || result.infected;
  const flagged = records.map((r) => ({
    path: r.path,
    size: r.size,
    severity: topSeverity(r.findings),
    verdict: verdictFor(topSeverity(r.findings)),
    site: r.site ? { type: r.site.type, role: r.site.role, root: r.site.root } : null,
    findings: r.findings.map((f) => ({
      rule: f.id,
      name: f.name,
      severity: f.severity,
      category: f.category,
      line: f.line,
      matches: f.matches || 1,
      ...(f.matchesCapped ? { matchesCapped: true } : {}),
      ...(extra.verbose === true ? { evidence: f.evidence } : {}),
      description: f.description
    }))
  }));
  const verdicts = countVerdicts(flagged);
  return terminalSafeJson(
    {
      tool: "JaySift",
      vendor: "JayHackPro",
      version: extra.version || null,
      startedAt: result.startedAt,
      durationMs: result.durationMs,
      targets: result.targets,
      sites: (result.sites || []).map(({ type, root, version }) => ({ type, root, version: siteVersion(version) })),
      summary: {
        coverage: coverageFor(result),
        note: "Counts reflect the rules and filters used. A match alone cannot confirm an infection. A scan can miss threats.",
        scanned: result.stats.scanned,
        unreadableDirs: result.stats.unreadableDirs,
        unreadableEntries: result.stats.unreadableEntries,
        skippedLinks: result.stats.skippedLinks,
        skippedHardlinks: result.stats.skippedHardlinks,
        skippedFilesystems: result.stats.skippedFilesystems,
        partialAnalysis: result.stats.partialAnalysis,
        filteredFiles: result.stats.filteredFiles,
        duplicates: result.stats.duplicates,
        limitReached: result.stats.limitReached,
        unfinished: result.unfinished ?? { count: 0, paths: [] },
        skippedSpecial: result.stats.skippedSpecial,
        ignoredRules: result.stats.ignoredRules,
        filteredFindings: result.stats.filteredFindings,
        minSeverity: result.minSeverity,
        // Kept for readers of the v1 format. No rule matched these files.
        clean: result.stats.clean,
        flagged: records.length,
        likelyMalicious: verdicts.likelyMalicious,
        review: verdicts.review,
        infected: records.length,
        skippedLarge: result.stats.skippedLarge,
        unreadable: result.stats.unreadable,
        skippedDirs: result.stats.skippedDirs || 0,
        skippedDirNames: result.skippedDirNames || [],
        worstSeverity: worstSeverity(result),
        bySeverity: result.countsBySeverity,
        byCategory: result.countsByCategory
      },
      flagged,
      // The old name for "flagged". Kept so existing scripts keep working.
      infected: flagged
    },
    2
  );
}
