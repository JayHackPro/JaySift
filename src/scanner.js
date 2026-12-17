/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */

import path from "node:path";
import { coverageFor } from "./coverage.js";
import { checkReadLimit, readScanFile, resolveScanPath } from "./read-file.js";
import { walk, DEFAULT_SKIP_DIRS, skipDirsWithout, MAX_SCAN, scanScope, ScanLimit } from "./walk.js";
import { rulesForKind, globalize, kindForPath } from "./rules.js";
import { runHeuristics, runByteHeuristics, evidenceAt } from "./heuristics.js";
import { matchHash } from "./hashes.js";
import { readPhp, opensWithPhp } from "./php.js";
import { runPhpFlow } from "./flow.js";
import { runPhpCalls } from "./calls.js";
import { runServerConfigChecks } from "./serverconfig.js";
import { SEVERITY_RANK, topSeverity, verdictFor } from "./severity.js";
import { classifySiteFile, wordpressIndex } from "./site.js";

export { SEVERITY_RANK };
const DEFAULT_MAX_BYTES = 5 * 1024 * 1024; // 5 MB
const MATCHES_PER_RULE = 25;
// Folders to name when a limit stops the scan. The count covers the rest.
const UNFINISHED_SHOWN = 20;
// Files with these kinds are always read as text, even if a stray null byte
// would otherwise mark them binary, so a null cannot be used to hide code.
const SCRIPT_KINDS = new Set(["php", "js", "html", "asp", "python", "perl", "shell", "htaccess", "phpini"]);

/** Is this buffer most likely binary? Checks for NUL bytes in the head. */
function looksBinary(buffer) {
  const limit = Math.min(buffer.length, 8192);
  for (let i = 0; i < limit; i++) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

/** All line numbers where a rule pattern hits, capped so a noisy file stays readable. */
function findMatches(text, pattern) {
  const re = globalize(pattern);
  const hits = [];
  let m;
  let line = 1, offset = 0;
  while (hits.length < MATCHES_PER_RULE && (m = re.exec(text)) !== null) {
    while (offset < m.index) {
      if (text.charCodeAt(offset++) === 10) line++;
    }
    hits.push(line);
    if (m.index === re.lastIndex) re.lastIndex++; // avoid a zero-width loop
  }
  return hits;
}

/** Two sorted line lists as one, without repeats, still capped. */
function mergeLines(a, b) {
  return [...new Set([...a, ...b])].sort((x, y) => x - y).slice(0, MATCHES_PER_RULE);
}

/**
 * Scan one already-read file and return its findings.
 *
 * @param {string} filePath
 * @param {Buffer} buffer
 * @param {object} [options]
 * @param {boolean} [options.includeEvidence] include private excerpts in returned findings
 */
export function scanBuffer(filePath, buffer, options = {}) {
  const ignore = options.ignoreRules || new Set();
  const kind = kindForPath(filePath);
  const findings = [];

  // Check the whole-file digest, including binary files.
  const hashHit = matchHash(buffer, options.extraHashes);
  if (hashHit && !ignore.has(hashHit.id)) findings.push(hashHit);

  // Byte and path checks run on every file, so a webshell hidden inside a
  // real (binary) image is still caught.
  for (const h of runByteHeuristics(filePath, buffer)) {
    if (!ignore.has(h.id)) findings.push(h);
  }

  const doText = !looksBinary(buffer) || SCRIPT_KINDS.has(kind);
  if (doText) {
    const text = buffer.toString("utf8");

    // A file that opens with a PHP tag is a PHP script, whatever it is called.
    const scanKind = kind === "other" && opensWithPhp(text) ? "php" : kind;

    // In PHP the rules read the code with its comments blanked. When the
    // reading is uncertain they read the untouched text as well.
    const php = scanKind === "php" ? readPhp(text) : null;
    let partial = Boolean(php?.failed);

    for (const rule of rulesForKind(scanKind, ignore)) {
      let lines;
      if (!php || rule.inComments) lines = findMatches(text, rule.pattern);
      else if (php.sure) lines = findMatches(php.masked, rule.pattern);
      else lines = mergeLines(findMatches(php.masked, rule.pattern), findMatches(text, rule.pattern));
      if (!lines.length) continue;
      findings.push({
        id: rule.id,
        name: rule.name,
        severity: rule.severity,
        category: rule.category,
        line: lines[0],
        matches: lines.length,
        ...(lines.length === MATCHES_PER_RULE ? { matchesCapped: true } : {}),
        lines,
        evidence: evidenceAt(text, lines[0]),
        description: rule.description,
        references: rule.references || []
      });
    }

    const near = options.root && options.root !== filePath
      ? "/" + path.relative(path.dirname(options.root), filePath) : filePath;
    for (const h of runHeuristics({ path: filePath, near, buffer, text, kind: scanKind, php })) {
      if (!ignore.has(h.id)) findings.push(h);
    }

    // A value followed from the request or a decoder into eval or a command.
    if (php) {
      for (const f of runPhpFlow(text, php)) {
        if (!ignore.has(f.id)) findings.push(f);
      }
    }

    // A command or code function called by a name held in a string.
    if (php) {
      for (const f of runPhpCalls(text, php, () => { partial = true; })) {
        if (!ignore.has(f.id)) findings.push(f);
      }
    }

    if (partial) options.onPartial?.();

    // Directives in .htaccess and PHP ini files.
    if (kind === "htaccess" || kind === "phpini") {
      for (const f of runServerConfigChecks(kind, text)) {
        if (!ignore.has(f.id)) findings.push(f);
      }
    }
  }

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) || a.line - b.line);
  // Apply the privacy default to every detector before any result or callback leaves this module.
  if (options.includeEvidence !== true) {
    for (const finding of findings) delete finding.evidence;
  }
  return findings;
}

/**
 * Scan one or more targets (files or directories).
 *
 * @param {string[]} targets
 * @param {object} [options]
 * @param {number} [options.maxBytes]        skip files larger than this
 * @param {object} [options.limits]          lower scan-wide entries, depth, pathBytes, readBytes or findings ceilings
 * @param {boolean} [options.includeEvidence] include private excerpts in findings and onFile callbacks
 * @param {Set<string>} [options.ignoreRules]
 * @param {Map} [options.extraHashes]
 * @param {Set<string>} [options.skipDirs]     directory names to skip (default DEFAULT_SKIP_DIRS)
 * @param {Iterable<string>} [options.includeDirs]  default-skipped names to scan anyway, or "all"
 * @param {string} [options.minSeverity]     drop findings below this level
 * @param {(info:{path:string,findings:Array}) => void|Promise<void>} [options.onFile]
 *   gets a copy of each flagged record as it is found. The scan waits for it.
 *   `site` is missing from the copy, because it is known only at the end. An
 *   error thrown here stops the scan and is passed on to the caller.
 * @returns {Promise<object>} the scan result. `flagged` lists every file with
 *   a finding, worst first; each carries its `severity` and a `verdict` of
 *   "likely-malicious" (critical or high) or "review" (medium or low).
 *   `infected` is the old name for the same list and is kept so existing
 *   code keeps working. `coverage` reports limitations independently of
 *   the findings. `stats.clean` counts files where no rule matched.
 *   `stats.filteredFiles` counts files whose findings were all filtered out.
 *   `unfinished` counts and names the folders a limit kept the scan from
 *   finishing. Scan those separately.
 */
export async function scan(targets, options = {}) {
  if (Array.isArray(targets) && targets.length > MAX_SCAN.entries) throw new RangeError("Too many scan targets.");
  targets = Array.isArray(targets) ? Array.from(targets) : [];
  if (!targets.length || targets.some(t => typeof t !== "string" || !t.trim())) {
    throw new TypeError("Choose at least one local file or folder.");
  }
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  checkReadLimit(maxBytes);
  const scope = scanScope(options.limits);
  const detectorOptions = { ignoreRules: options.ignoreRules, extraHashes: options.extraHashes, includeEvidence: options.includeEvidence === true };
  if (options.minSeverity != null &&
      (typeof options.minSeverity !== "string" || !Object.hasOwn(SEVERITY_RANK, options.minSeverity))) {
    throw new TypeError("Choose a minimum severity of low, medium, high or critical.");
  }
  const minRank = options.minSeverity == null ? 0 : SEVERITY_RANK[options.minSeverity];
  const skipDirs = options.skipDirs || (options.includeDirs ? skipDirsWithout(options.includeDirs) : DEFAULT_SKIP_DIRS);

  const started = Date.now();
  const flagged = [];
  const result = {
    targets,
    flagged,
    infected: flagged,
    stats: {
      scanned: 0, bytes: 0, clean: 0,
      skippedDirs: 0, skippedLinks: 0, skippedSpecial: 0, skippedLarge: 0,
      skippedHardlinks: 0, skippedFilesystems: 0, duplicates: 0, limitReached: null,
      unreadable: 0, unreadableDirs: 0, unreadableEntries: 0,
      partialAnalysis: 0,
      ignoredRules: options.ignoreRules?.size ?? 0, filteredFindings: 0, filteredFiles: 0
    },
    minSeverity: options.minSeverity ?? null,
    skippedDirNames: [],
    unfinished: { count: 0, paths: [] },
    sites: [],
    countsBySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
    countsByCategory: {},
    startedAt: new Date(started).toISOString(),
    durationMs: 0
  };

  const skippedNames = new Set();
  const onSkip = (name) => {
    result.stats.skippedDirs++;
    skippedNames.add(name);
  };
  const onOmit = reason => { result.stats[reason]++; };
  const onUnfinished = paths => {
    const { unfinished } = result;
    unfinished.count += paths.length;
    unfinished.paths.push(...paths.slice(0, UNFINISHED_SHOWN - unfinished.paths.length));
  };

  const wordpress = wordpressIndex();
  // Fix the scope before any asynchronous reads or callbacks can change it.
  const roots = [];
  let targetBytes = 0;
  for (const target of targets) {
    targetBytes += Buffer.byteLength(target);
    if (targetBytes > MAX_SCAN.pathBytes) throw new RangeError("Too many bytes in target paths.");
    try {
      roots.push(resolveScanPath(target));
    } catch {
      onOmit("unreadableEntries");
    }
  }
  // Visit enclosing directories before individual files so that deduplication
  // preserves site metadata even when a file was listed first.
  roots.sort((a, b) => a.length - b.length);
  let remainingBytes = scope.max.readBytes;
  let remainingFindings = scope.max.findings;
  const traversal = { scope, skipDirs, onSkip, onOmit, onUnfinished, onOpenDir: wordpress.onOpenDir };
  let begun = 0;
  try {
    for (const root of roots) {
      begun++;
      for await (const entry of walk(root, traversal)) {
        if (entry.size > maxBytes) {
          result.stats.skippedLarge++;
          continue;
        }
        if (!remainingFindings) throw new ScanLimit("findings");
        if (entry.size > remainingBytes) throw new ScanLimit("readBytes");
        // Include failed attempts, even if a file changes halfway through a read.
        remainingBytes -= entry.size;
        let buffer;
        try {
          const read = await readScanFile(entry.path, maxBytes, entry.size, entry.device);
          if (read.skipped) {
            onOmit(read.skipped);
            continue;
          }
          buffer = read.buffer;
        } catch {
          result.stats.unreadable++;
          continue;
        }
        wordpress.onFile(entry.path, buffer, root);
        result.stats.scanned++;
        result.stats.bytes += buffer.length;

        let findings = scanBuffer(entry.path, buffer, {
          ...detectorOptions, root, onPartial: () => onOmit("partialAnalysis")
        });
        const matched = findings.length > 0;
        if (minRank) {
          const before = findings.length;
          findings = findings.filter((f) => (SEVERITY_RANK[f.severity] || 0) >= minRank);
          result.stats.filteredFindings += before - findings.length;
        }

        if (!findings.length) {
          if (matched) result.stats.filteredFiles++;
          else result.stats.clean++;
          continue;
        }
        const truncated = findings.length > remainingFindings;
        if (truncated) findings.length = remainingFindings;
        remainingFindings -= findings.length;
        for (const f of findings) {
          result.countsBySeverity[f.severity] = (result.countsBySeverity[f.severity] || 0) + 1;
          result.countsByCategory[f.category] = (result.countsByCategory[f.category] || 0) + 1;
        }
        const severity = topSeverity(findings);
        const record = { path: entry.path, size: buffer.length, severity, verdict: verdictFor(severity), findings };
        flagged.push(record);
        if (typeof options.onFile === "function") await options.onFile(structuredClone(record));
        if (truncated) throw new ScanLimit("findings");
      }
    }
  } catch (error) {
    if (!(error instanceof ScanLimit)) throw error;
    result.stats.limitReached = error.key;
    onUnfinished(roots.slice(begun));
  }
  result.stats.duplicates = scope.duplicates;

  result.infected.sort(
    (a, b) => topRank(b.findings) - topRank(a.findings) || a.path.localeCompare(b.path)
  );

  // Which flagged files are the site's own code. The report gives these
  // different advice: replace with a clean copy rather than only remove.
  result.sites = wordpress.sites();
  const wpRoots = new Set(result.sites.map(site => site.root));
  if (wpRoots.size) for (const record of result.infected) {
    // Search only the ancestors of this file, even on multi-site backups.
    for (let dir = path.dirname(record.path); dir !== path.dirname(dir); dir = path.dirname(dir)) {
      if (!wpRoots.has(dir)) continue;
      const site = classifySiteFile(record.path, [dir]);
      if (site) record.site = site;
      break;
    }
  }

  result.skippedDirNames = [...skippedNames].sort();
  result.coverage = coverageFor(result);
  result.durationMs = Date.now() - started;
  return result;
}

function topRank(findings) {
  let top = 0;
  for (const f of findings) top = Math.max(top, SEVERITY_RANK[f.severity] || 0);
  return top;
}

/** Highest visible severity, or null when no findings were reported. */
export function worstSeverity(result) {
  let worst = null;
  let rank = 0;
  for (const level of ["critical", "high", "medium", "low"]) {
    if (result.countsBySeverity[level] > 0 && SEVERITY_RANK[level] > rank) {
      worst = level;
      rank = SEVERITY_RANK[level];
    }
  }
  return worst;
}
