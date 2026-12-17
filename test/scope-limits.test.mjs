import { test } from "node:test";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/scanner.js";
import { readScanFile } from "../src/read-file.js";
import { walk } from "../src/walk.js";
import { formatHuman, toJson } from "../src/report.js";
import { scanExitCode } from "../src/review.js";
import { parseHashList, sha256 } from "../src/hashes.js";

async function fixture(t) {
  const base = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), "sift-limits-"));
  t.after(() => fs.rm(base, { recursive: true, force: true }));
  const site = path.join(base, "site");
  await fs.mkdir(site);
  const first = path.join(site, "a.txt");
  const second = path.join(site, "b.txt");
  await fs.writeFile(first, "abc");
  await fs.writeFile(second, "abc");
  return { base, site, first, second };
}

const extraHashes = parseHashList(sha256(Buffer.from("abc")) + "  Test bytes");

function incomplete(result, key) {
  assert.equal(result.stats.limitReached, key);
  assert.equal(result.coverage.status, "incomplete");
  assert.equal(scanExitCode(result), 2);
  const { summary } = JSON.parse(toJson(result));
  assert.equal(summary.limitReached, key);
  assert.deepEqual(summary.coverage, result.coverage);
  assert.match(formatHuman(result), /Incomplete scan/);
}

test("hard links into the selected tree never reach open", async t => {
  const { base, site } = await fixture(t);
  const outside = path.join(base, "outside.txt");
  const alias = path.join(site, "alias.txt");
  await fs.writeFile(outside, "outside");
  await fs.link(outside, alias);
  const open = fs.open;
  let opened = false;
  t.mock.method(fs, "open", async (file, ...args) => {
    if (file === alias || file === outside) opened = true;
    return open(file, ...args);
  });
  assert.deepEqual(await readScanFile(alias, 200), { skipped: "skippedHardlinks" });
  const direct = await scan([alias]);
  assert.equal(direct.stats.scanned, 0);
  const result = await scan([site]);
  assert.equal(result.stats.scanned, 2);
  assert.equal(result.stats.skippedHardlinks, 1);
  assert.equal(scanExitCode(result), 2);
  assert.equal(JSON.parse(toJson(result)).summary.skippedHardlinks, 1);
  assert.match(formatHuman(result), /multiple hard links/);
  assert.equal(opened, false);
});

test("a changed link count between inspection and open prevents a read", async t => {
  const { first } = await fixture(t);
  const info = await fs.lstat(first);
  let read = false, closed = false;
  t.mock.method(fs, "open", async () => ({
    async stat() { return { ...info, nlink: 2, isFile: () => true }; },
    async read() { read = true; return { bytesRead: 0 }; },
    async close() { closed = true; }
  }));
  assert.deepEqual(await readScanFile(first, 3), { skipped: "unreadable" });
  assert.ok(closed && !read);
});

test("explicit and overlapping paths scan each file once without deduplicating equal content", async t => {
  const { site, first } = await fixture(t);
  const result = await scan([first, site, site, first], { extraHashes });
  assert.equal(result.stats.scanned, 2);
  assert.equal(result.flagged.length, 2);
  assert.equal(result.stats.duplicates, 3);
  assert.equal(JSON.parse(toJson(result)).summary.duplicates, 3);
  assert.match(formatHuman(result), /3 repeated paths/);
  assert.equal(scanExitCode(result), 1);
});

test("a repeated WordPress file keeps its enclosing site classification", async t => {
  const { site } = await fixture(t);
  const settings = path.join(site, "wp-settings.php");
  await fs.writeFile(settings, "abc");
  await fs.mkdir(path.join(site, "wp-includes"));
  const result = await scan([settings, site], { extraHashes });
  assert.equal(result.sites[0].root, site);
  assert.equal(result.flagged.find(r => r.path === settings).site.role, "core");
  assert.equal(result.stats.scanned, 3);
});

test("entry and byte allowances are inclusive and shared between targets", async t => {
  const { site, first, second } = await fixture(t);
  const result = await scan([site], { limits: { entries: 3, readBytes: 6 } });
  assert.equal(scanExitCode(result), 0);
  incomplete(await scan([site], { limits: { entries: 2 } }), "entries");
  const limited = await scan([first, second], { limits: { readBytes: 5 } });
  incomplete(limited, "readBytes");
  assert.equal(limited.stats.scanned, 1);
  assert.equal(limited.stats.bytes, 3);
  assert.deepEqual(await readScanFile(first, 9, 2), { skipped: "unreadable" });
});

test("excluded entries still count and the direct walker stops at its ceiling", async t => {
  const { site } = await fixture(t);
  await fs.mkdir(path.join(site, "vendor"));
  incomplete(await scan([site], { limits: { entries: 3 } }), "entries");
  await assert.rejects(async () => {
    for await (const entry of walk(site, { limits: { entries: 1 } })) assert.fail(entry.path);
  }, RangeError);
});

test("depth and UTF-8 path budgets report omissions", async t => {
  const { site } = await fixture(t);
  const file = path.join(site, "首页.txt");
  await fs.writeFile(file, "ok");
  incomplete(await scan([file], { limits: { pathBytes: Buffer.byteLength(file) - 1 } }), "pathBytes");
  assert.equal(scanExitCode(await scan([file], { limits: { pathBytes: Buffer.byteLength(file) } })), 0);
  await fs.mkdir(path.join(site, "a", "b"), { recursive: true });
  incomplete(await scan([site], { limits: { depth: 1 } }), "depth");
  assert.equal(scanExitCode(await scan([site], { limits: { depth: 2 } })), 0);
});

test("report bounds preserve visible matches while signaling incomplete results", async t => {
  const { site, first } = await fixture(t);
  const limits = { findings: 1 };
  assert.equal(scanExitCode(await scan([first], { extraHashes, limits })), 1);
  const result = await scan([site], { extraHashes, limits });
  incomplete(result, "findings");
  assert.equal(result.flagged.length, 1);
  assert.equal(result.stats.scanned, 1);
  assert.equal(result.countsBySeverity.medium, 1);
});

test("invalid, unknown or raised ceilings cannot disable a limit", async () => {
  for (const limits of [
    { entries: 0 }, { entries: Infinity }, { entries: 50_001 }, { depth: 65 },
    { readBytes: 2 ** 31 + 1 }, { pathBytes: 1.5 }, { findings: "1" }, { bytes: 2 }
  ]) await assert.rejects(scan(["unused"], { limits }), RangeError);
});

test("invalid severity input cannot silently change the report", async () => {
  for (const minSeverity of ["unknown", "constructor", "__proto__", "", 0, ["high"]]) {
    await assert.rejects(scan(["missing.txt"], { minSeverity }), /minimum severity/);
  }
});
