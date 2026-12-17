#!/usr/bin/env node
/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */

import { constants, promises as fs } from "node:fs";
import { inspectScanPath, readScanFile } from "../src/read-file.js";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { actionProblem, comparisonOutput, display, scanExitCode } from "../src/review.js";
import { compareCopies } from "../src/compare.js";
import { scan } from "../src/scanner.js";
import { parseHashList } from "../src/hashes.js";
import { formatHuman, toJson, summaryLine } from "../src/report.js";
import { renderBanner } from "../src/banner.js";
import { selfTest } from "../src/selftest.js";
import { color, setColor } from "../src/colors.js";

const SEVERITIES = ["critical", "high", "medium", "low"];
const here = path.dirname(fileURLToPath(import.meta.url));

function brandBanner(v) {
  return renderBanner({
    subtitle: "JaySift  ·  website file review",
    version: v,
    url: "github.com/JayHackPro/JaySift"
  });
}

async function version() {
  // This is our own manifest. Some package managers install it as a hard link.
  const manifest = await fs.open(path.join(here, "..", "package.json"), constants.O_RDONLY);
  let v;
  try {
    v = JSON.parse(await manifest.readFile("utf8")).version;
  } finally {
    await manifest.close();
  }
  if (!/^\d+\.\d+\.\d+(?:-[\w.-]+)?$/.test(v)) throw new Error("Invalid package version");
  return v;
}

const BOOLEAN_FLAGS = new Set([
  "selftest",
  "json", "no-color", "verbose",
  "help", "version", "banner", "no-banner"
]);
const VALUE_FLAGS = new Set(["compare", "min-severity", "ignore-rule", "hashes", "max-size", "include"]);
const LIST_FLAGS = new Set(["ignore-rule", "include"]);
const ALIASES = { h: "help", V: "version", v: "verbose", j: "json" };

// A website address is not something JaySift can open. It reads files.
const LOOKS_LIKE_URL = /^[a-z][a-z0-9+.-]*:\/\//i;
const LOOKS_LIKE_HOST = /^(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/.*)?$/i;

function parseArgs(argv) {
  const flags = { "ignore-rule": [], include: [] };
  const positionals = [];
  let bad = null;

  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith("--")) {
      let name = arg.slice(2);
      let value = null;
      const eq = name.indexOf("=");
      if (eq !== -1) {
        value = name.slice(eq + 1);
        name = name.slice(0, eq);
      }
      if (VALUE_FLAGS.has(name)) {
        if (value === null) value = argv[++i];
        if (!value?.trim() || value.startsWith("-")) { bad = `--${name} needs a value`; break; }
        if (!LIST_FLAGS.has(name) && Object.hasOwn(flags, name)) { bad = "Repeated option"; break; }
        if (LIST_FLAGS.has(name)) {
          const items = value.split(",").map(s => s.trim());
          if (items.includes("")) { bad = "Empty list entry"; break; }
          flags[name].push(...items);
        }
        else flags[name] = value;
      } else if (BOOLEAN_FLAGS.has(name)) {
        if (value !== null) { bad = "This option does not take a value"; break; }
        flags[name] = true;
      } else {
        bad = "unknown option";
        break;
      }
    } else if (arg.startsWith("-") && arg.length > 1) {
      const short = arg.slice(1);
      const full = Object.hasOwn(ALIASES, short) && ALIASES[short];
      if (!full) { bad = "unknown option"; break; }
      flags[full] = true;
    } else {
      positionals.push(arg);
    }
  }
  return { flags, positionals, bad };
}

const helpText = [
  "JaySift  ·  website file review",
  "",
  "Usage",
  "  jaysift <file or folder> [more paths] [options]",
  "  jaysift --compare <trusted folder> <snapshot folder>",
  "  jaysift --selftest      Check hash matching in memory",
  "",
  "Use separate, stable local copies. JaySift skips links and never repairs files.",
  "  --max-size <MiB>        Per-file limit (default 5, maximum 64)",
  "  --min-severity <level>  low, medium, high or critical",
  "  --ignore-rule <IDs>     Skip named rules, separated by commas",
  "  --include <names>       Scan skipped folders by name, or all",
  "  --hashes <file>         Local SHA-256 list, one per line (up to 1 MiB)",
  "  --json, -j              Machine-readable report with private paths",
  "  --verbose, -v           Include private source excerpts",
  "  --no-color, --no-banner, --version, --help",
  "",
  "Exit 0  No matches or differences in a complete check",
  "Exit 1  Findings or differences to review",
  "Exit 2  Error, incomplete check, or limited scan with no visible findings",
  "The scan stops at 50,000 entries, 2 GiB of reads, 64 folder levels,",
  "32 MiB of paths or 25,000 findings. Hard-linked files are skipped.",
  "A match needs review. A scan can miss threats."
].join("\n") + "\n";

function fail(message) {
  process.stderr.write(color.red("  error: ") + message + "\n");
  process.stderr.write(color.dim("  run  jaysift --help  for usage\n"));
  process.exitCode = 2;
}

/** Someone passed a website address. Say plainly what JaySift can do instead. */
function failUrl(target) {
  fail("JaySift scans files on disk and cannot connect to a URL. Use a separate offline copy of your website.");
}

async function main() {
  const { flags, positionals, bad } = parseArgs(process.argv.slice(2));
  if (flags["no-color"] || flags.json) setColor(false);

  if (bad) return fail(display(bad));
  const problem = actionProblem(flags, positionals);
  if (problem) return fail(problem);
  const v = await version();
  if (flags.banner) { process.stdout.write(brandBanner(v) + "\n"); return; }
  if (flags.help) { process.stdout.write(helpText); return; }
  if (flags.version) { process.stdout.write(v + "\n"); return; }
  if (flags.compare) {
    if (positionals.length !== 1 || [flags.compare, ...positionals].some(t => LOOKS_LIKE_URL.test(t))) {
      return fail("Choose a trusted backup and one separate local site folder.");
    }
    const result = await compareCopies(flags.compare, positionals[0]);
    const { code, output } = comparisonOutput(result, v, flags.json);
    process.stdout.write(output);
    process.exitCode = code;
    return;
  }

  if (flags.selftest) {
    const result = selfTest();
    process.stdout.write(flags.json ? JSON.stringify(result) + "\n" :
      (result.passed ? "Both hash checks passed. " : "Hash check failed. ") + result.note + "\n");
    process.exitCode = result.passed ? 0 : 2;
    return;
  }
  if (!positionals.length) return fail("Choose an offline file or folder to review. No scan started.");
  if (flags["min-severity"] && !SEVERITIES.includes(flags["min-severity"])) {
    return fail(`--min-severity must be one of ${SEVERITIES.join(", ")}`);
  }
  let maxBytes;
  if (flags["max-size"]) {
    const mb = Number(flags["max-size"]);
    if (!/^(?:\d+\.?\d*|\.\d+)$/.test(flags["max-size"]) || !Number.isFinite(mb) || mb <= 0 || mb > 64) return fail("--max-size must be greater than zero and at most 64 MiB");
    maxBytes = Math.round(mb * 1024 * 1024);
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 64 * 1024 * 1024) {
      return fail("Choose a size limit between one byte and 64 MiB.");
    }
  }

  const targets = positionals;
  for (const t of targets) {
    if (LOOKS_LIKE_URL.test(t)) return failUrl(t);
    try {
      const stat = await inspectScanPath(t);
      if (!stat.isFile() && !stat.isDirectory()) return fail("Choose an ordinary local file or folder without links.");
    } catch {
      if (LOOKS_LIKE_HOST.test(t)) return failUrl(t);
      return fail("no such file or folder, or the path is unavailable");
    }
  }

  let extraHashes;
  if (flags.hashes) {
    try {
      const { buffer } = await readScanFile(flags.hashes, 1024 * 1024);
      const lines = new TextDecoder("utf-8", { fatal: true }).decode(buffer).split("\n");
      if (lines.some(line => line.length > 512 || !/^(?:#.*|[a-f0-9]{64}(?:\s+.*)?)?$/i.test(line.trim()))) {
        return fail("Check the hash list. Each entry needs a SHA-256 digest and an optional short label.");
      }
      extraHashes = parseHashList(lines.join("\n"));
      if (!extraHashes.size) return fail("The hash list contains no entries.");
    } catch {
      return fail("Choose a readable local hash list of up to 1 MiB without links.");
    }
  }
  const result = await scan(targets, {
    ignoreRules: new Set(flags["ignore-rule"]),
    includeDirs: flags.include,
    extraHashes,
    maxBytes,
    minSeverity: flags["min-severity"],
    includeEvidence: flags.verbose === true,
    followSymlinks: false
  });

  const showBanner = !flags.json && !flags["no-banner"];

  if (flags.json) {
    process.stdout.write(toJson(result, { version: v, verbose: flags.verbose }) + "\n");
  } else {
    if (showBanner) process.stdout.write(brandBanner(v));
    process.stdout.write(formatHuman(result, { verbose: flags.verbose, header: !showBanner }));
    process.stderr.write(color.dim("  " + summaryLine(result)) + "\n");
  }

  process.exitCode = scanExitCode(result);
}

main().catch(() => fail("Could not complete the check. Verify the paths and use an offline copy."));
