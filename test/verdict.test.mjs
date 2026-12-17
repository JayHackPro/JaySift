import { test } from "node:test";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/scanner.js";
import { formatHuman, summaryLine, toJson } from "../src/report.js";
import { topSeverity, verdictFor, countVerdicts } from "../src/severity.js";
import { setColor } from "../src/colors.js";

const CRITICAL = "<?php exit; eval(base64_decode(''));";
const HIGH = "<?php exit; $f = create_function('', 'return 1;');";
const MEDIUM = '<nav><div style="display:none"><a href="/a">A</a> <a href="/b">B</a></div></nav>';
const LOW = "<?php exit; move_uploaded_file($_FILES['f']['tmp_name'], $dest);";

/** A folder with one file at each severity, plus a clean one. */
async function tree(which = ["critical", "high", "medium", "low"]) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "jaysift-verdict-"));
  const site = path.join(dir, "site");
  await fs.mkdir(site);
  const bodies = { critical: CRITICAL, high: HIGH, medium: MEDIUM, low: LOW };
  const files = {};
  for (const level of which) {
    files[level] = path.join(site, `${level}.php`);
    await fs.writeFile(files[level], bodies[level]);
  }
  await fs.writeFile(path.join(site, "clean.php"), "<?php echo 'hello';");
  return { dir, site, files };
}

test("the highest severity sets the review priority", () => {
  assert.equal(verdictFor("critical"), "likely-malicious");
  assert.equal(verdictFor("high"), "likely-malicious");
  assert.equal(verdictFor("medium"), "review");
  assert.equal(verdictFor("low"), "review");
  assert.equal(topSeverity([{ severity: "low" }, { severity: "high" }, { severity: "medium" }]), "high");
  assert.equal(topSeverity([]), null);
});

test("every flagged file carries its severity and verdict, and the old list name still works", async () => {
  const { dir, site } = await tree();
  try {
    const result = await scan([site]);
    assert.equal(result.flagged.length, 4);
    assert.equal(result.infected, result.flagged, "infected is the same list under its old name");
    const byName = Object.fromEntries(result.flagged.map((r) => [path.basename(r.path, ".php"), r]));
    for (const level of ["critical", "high", "medium", "low"]) assert.equal(byName[level].severity, level);
    assert.equal(byName.critical.verdict, "likely-malicious");
    assert.equal(byName.high.verdict, "likely-malicious");
    assert.equal(byName.medium.verdict, "review");
    assert.equal(byName.low.verdict, "review");
    assert.deepEqual(countVerdicts(result.flagged), { likelyMalicious: 2, review: 2 });
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("the report separates high priority findings from lower priority matches", async () => {
  const { dir, site } = await tree();
  setColor(false);
  try {
    const result = await scan([site]);
    const text = formatHuman(result);
    assert.doesNotMatch(text, /infected/i);
    assert.match(text, /2 high priority, 2 for review, 1 without a matching finding/);
    assert.match(text, /cannot confirm an infection/);
    assert.doesNotMatch(text, /--quarantine/);
    assert.equal(summaryLine(result), "4 files flagged in 5 files scanned.");
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("a scan with only medium and low findings asks for review without assigning a diagnosis", async () => {
  const { dir, site } = await tree(["medium", "low"]);
  setColor(false);
  try {
    const result = await scan([site]);
    const text = formatHuman(result);
    assert.doesNotMatch(text, /infected/i);
    assert.match(text, /0 high priority, 2 for review/);
    assert.match(text, /Compare flagged files/);
    assert.equal(summaryLine(result), "2 files flagged in 3 files scanned.");
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("JSON keeps the legacy aliases for flagged files", async () => {
  const { dir, site } = await tree();
  try {
    const data = JSON.parse(toJson(await scan([site])));
    assert.equal(data.summary.flagged, 4);
    assert.equal(data.summary.likelyMalicious, 2);
    assert.equal(data.summary.review, 2);
    assert.equal(data.summary.infected, 4, "old count kept for existing scripts");
    assert.equal(data.flagged.length, 4);
    assert.deepEqual(data.infected, data.flagged);
    assert.ok(!Object.hasOwn(data, "quarantine"));
    assert.deepEqual(data.flagged.map((r) => r.verdict).sort(), ["likely-malicious", "likely-malicious", "review", "review"]);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("reviewing findings leaves every source file in place and unchanged", async t => {
  const { dir, site, files } = await tree();
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const initial = await fs.readdir(site);
  const result = await scan([site]);
  assert.equal(result.flagged.length, 4);
  assert.deepEqual(await fs.readdir(dir), ["site"]);
  assert.deepEqual((await fs.readdir(site)).sort(), initial.sort());
  for (const [level, body] of Object.entries({ critical: CRITICAL, high: HIGH, medium: MEDIUM, low: LOW })) {
    assert.equal(await fs.readFile(files[level], "utf8"), body);
  }
});
