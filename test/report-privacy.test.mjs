import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { setColor } from "../src/colors.js";
import { formatHuman, summaryLine, toJson } from "../src/report.js";

setColor(false);
const controls = "\x1b[2J\r\n\u009b\u202e\u2028\u{e0001}";
const unsafe = /[\x00-\x09\x0b-\x1f\x7f-\x9f\p{Cf}\p{Zl}\p{Zp}]/u;

function sample() {
  const root = path.resolve("private-root", "site");
  const site = { type: "wordpress", root, version: "6.8.2" };
  const finding = {
    severity: "high", name: "Example" + controls, id: "sample", line: 4,
    evidence: "private-source" + controls, description: "Check the file.",
    references: ["reference" + controls]
  };
  return {
    targets: [root], sites: [site], durationMs: 42,
    stats: {
      bytes: 31, scanned: 1, clean: 0, unreadable: 0, unreadableEntries: 0,
      unreadableDirs: 0, skippedLarge: 0, skippedSpecial: 0, skippedLinks: 0,
      skippedDirs: 0, ignoredRules: 0, filteredFindings: 0
    },
    countsBySeverity: { high: 1 },
    flagged: [{
      path: path.join(root, "theme", "index" + controls + ".php"),
      site: { ...site, role: "theme", advice: "untrusted advice" },
      findings: [finding]
    }]
  };
}

test("ordinary reports keep relative locations and omit source and parent folders", () => {
  const result = sample();
  const text = formatHuman(result);
  assert.doesNotMatch(text, /private-root|private-source|untrusted advice/);
  assert.match(text, /WordPress 6\.8\.2 at \./);
  assert.ok(text.includes(path.join("theme", "index")));
  assert.doesNotMatch(text, unsafe);
  assert.doesNotMatch(text, /\[2J\n/);
  const verbose = formatHuman(result, { verbose: true });
  assert.match(verbose, /private-source/);
  assert.doesNotMatch(verbose, unsafe);
  assert.doesNotMatch(verbose, /private-root/);
});

test("human reports label distinct targets and avoid revealing ancestor paths", () => {
  const result = sample();
  result.targets.unshift(path.resolve("different"));
  result.sites[0].root = path.dirname(result.targets[1]);
  result.sites[0].version = "private-source" + controls;
  const text = formatHuman(result);
  assert.match(text, /\[target 2\] theme/);
  assert.doesNotMatch(text, /different|private-root|private-source/);
  assert.doesNotMatch(text, unsafe);
  result.targets = [result.flagged[0].path];
  assert.match(formatHuman(result), /index/);
  assert.doesNotMatch(formatHuman(result), /private-root|theme[\\/]/);
});

test("JSON keeps private paths round-trippable without emitting terminal controls", () => {
  const result = sample();
  const raw = toJson(result);
  assert.doesNotMatch(raw, unsafe);
  assert.doesNotMatch(raw, /private-source/);
  const data = JSON.parse(raw);
  assert.deepEqual(data.targets, result.targets);
  assert.equal(data.flagged[0].path, result.flagged[0].path);
  assert.deepEqual(data.infected, data.flagged);
  assert.equal(data.summary.coverage.status, "scanned");
  const verbose = toJson(result, { verbose: true });
  assert.doesNotMatch(verbose, unsafe);
  assert.equal(JSON.parse(verbose).flagged[0].findings[0].evidence, "private-source" + controls);
});

test("a filtered scan and a read failure remain visible alongside findings", () => {
  const result = sample();
  result.stats.filteredFindings = 1;
  assert.match(summaryLine(result), /^Limited scan/);
  assert.match(formatHuman(result), /filter hid 1 finding/);
  result.stats.unreadable = 1;
  assert.match(summaryLine(result), /^Incomplete scan/);
  assert.match(formatHuman(result), /Could not read 1 file/);
  assert.equal(JSON.parse(toJson(result)).summary.coverage.status, "incomplete");
});

test("filtered findings never become a claim that no rule matched", () => {
  const result = sample();
  result.stats.filteredFindings = 1;
  result.stats.clean = 1;
  result.flagged = [];
  assert.match(summaryLine(result), /severity threshold/);
  assert.doesNotMatch(formatHuman(result), /No matching findings/);
  result.sites[0].version = "private-source";
  assert.doesNotMatch(toJson(result), /private-source/);
});
