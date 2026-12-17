import test from "node:test";
import assert from "node:assert/strict";
import { actionProblem, comparisonOutput, display, scanExitCode } from "../src/review.js";
import { compareCopies } from "../src/compare.js";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";

test("no action accepts file management or link traversal options", () => {
  const removed = {
    quarantine: true, "quarantine-severity": "low", restore: true, purge: true,
    list: true, vault: "store", yes: true, "dry-run": true, "follow-symlinks": true
  };
  for (const [key, value] of Object.entries(removed)) {
    for (const [mode, paths] of [
      [{}, ["site"]], [{ compare: "base" }, ["site"]], [{ selftest: true }, []],
      [{ help: true }, []], [{ version: true }, []], [{ banner: true }, []]
    ]) {
      assert.ok(actionProblem({ ...mode, [key]: value }, paths), key);
    }
  }
  for (const action of ["quarantine", "restore", "purge", "list"]) {
    assert.ok(actionProblem({ [action]: true, "dry-run": true }));
    assert.ok(actionProblem({ [action]: true, yes: true, "dry-run": true, vault: "store" }));
  }
});

test("actions reject conflicting flags and unexpected paths", () => {
  const defaults = { "ignore-rule": [], include: [] };
  for (const action of ["selftest", "banner", "help", "version"]) {
    assert.equal(actionProblem({ ...defaults, [action]: true }), null);
    assert.ok(actionProblem({ [action]: true }, ["folder"]));
    assert.ok(actionProblem({ [action]: true, compare: "base" }, ["copy"]));
    assert.ok(actionProblem({ [action]: true, include: ["vendor"] }));
  }
  assert.ok(actionProblem({ compare: "base", verbose: true }, ["copy"]));
  assert.ok(actionProblem({ compare: "base" }));
  assert.ok(actionProblem({ compare: "base" }, ["copy", "other"]));
  assert.equal(actionProblem({ ...defaults, compare: "base", json: true }, ["copy"]), null);
  assert.equal(actionProblem({ ...defaults, selftest: true, json: true }), null);
  assert.equal(actionProblem({ include: ["vendor"], verbose: true }, ["site"]), null);
});
test("unknown or incomplete scope always returns a distinct failure code", () => {
  for (const status of ["incomplete", "invalid", undefined]) {
    for (const flagged of [[], [{}]]) assert.equal(scanExitCode({ coverage: { status }, stats: { scanned: 1 }, flagged }), 2);
  }
  for (const scanned of [-1, 0, 0.5, NaN, "1"]) {
    for (const flagged of [[], [{}]]) {
      assert.equal(scanExitCode({ coverage: { status: "scanned" }, stats: { scanned }, flagged }), 2);
    }
  }
  for (const flagged of [null, undefined, ""]) {
    assert.equal(scanExitCode({ coverage: { status: "scanned" }, stats: { scanned: 1 }, flagged }), 2);
  }
});
test("only a complete scan with no findings returns zero", () => {
  for (const [status, withoutFindings, withFindings] of [
    ["scanned", 0, 1], ["limited", 2, 1], ["incomplete", 2, 2]
  ]) {
    const result = { coverage: { status }, stats: { scanned: 1 }, flagged: [] };
    assert.equal(scanExitCode(result), withoutFindings, status);
    result.flagged.push({});
    assert.equal(scanExitCode(result), withFindings, status);
  }
});
test("a filename cannot overwrite a terminal line or reverse a label", () => {
  assert.equal(display("首页.png"), "首页.png");
  assert.equal(display("title\n\r\u001b\u202e\u200b\u2028.php"), "title\\u{a}\\u{d}\\u{1b}\\u{202e}\\u{200b}\\u{2028}.php");
});
const row = { status: "different", added: ["page.txt"], removed: ["about.txt"], changed: ["home.txt"], unchanged: 8, skipped: 0 };
test("console labels all three groups and avoids a diagnosis", () => {
  const { output, code } = comparisonOutput(row, "test");
  assert.equal(code, 1);
  assert.match(output, /Added +page.txt/);
  assert.match(output, /Removed +about.txt/);
  assert.match(output, /Changed +home.txt/);
  assert.doesNotMatch(output, /virus|malware|safe|infected|clean/i);
});
test("missing coverage suppresses addition and removal claims in both outputs", () => {
  const partial = { ...row, skipped: 2, status: "incomplete" };
  const data = JSON.parse(comparisonOutput(partial, "test", true).output);
  assert.equal(data.added, null);
  assert.equal(data.removed, null);
  assert.deepEqual(data.changed, row.changed);
  const { output, code } = comparisonOutput(partial, "test");
  assert.equal(code, 2);
  assert.doesNotMatch(output, /page.txt|about.txt/);
});
test("long change lists remain complete in JSON and bounded on screen", () => {
  const changes = { ...row, changed: Array.from({length: 180}, (_, i) => "path" + i) };
  const data = JSON.parse(comparisonOutput(changes, "test", true).output);
  assert.equal(data.changed.length, 180);
  assert.equal(comparisonOutput(changes, "test").output.match(/^Changed /gm).length, 30);
  assert.match(comparisonOutput(changes, "test").output, /152 more/);
});
test("a synthetic site comparison is read-only and does not expose absolute paths or site text", async t => {
  const base = await fs.mkdtemp(path.join(os.tmpdir(), "sift-review-"));
  t.after(() => fs.rm(base, {recursive: true, force: true}));
  const copies = ["reference", "snapshot"].map(dir => path.join(base, dir));
  for (const copy of copies) {
    await fs.mkdir(copy);
    await fs.writeFile(path.join(copy, "menu.txt"), "private sample");
  }
  const check = async () => comparisonOutput(await compareCopies(...copies), "test", true);
  assert.equal((await check()).code, 0);
  const page = path.join(copies[1], "menu.txt");
  await fs.writeFile(page, "edited private sample");
  const { code, output } = await check();
  assert.equal(code, 1);
  assert.deepEqual(JSON.parse(output).changed, ["menu.txt"]);
  assert.ok(!output.includes(base) && !output.includes("private sample"));
  assert.equal(await fs.readFile(page, "utf8"), "edited private sample");
  assert.equal(await fs.readFile(path.join(copies[0], "menu.txt"), "utf8"), "private sample");
});
