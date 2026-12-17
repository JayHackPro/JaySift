import { test } from "node:test";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import path from "node:path";
import os from "node:os";
import { scan, scanBuffer } from "../src/scanner.js";
import { toJson } from "../src/report.js";
import { scanExitCode } from "../src/review.js";
import { readScanFile } from "../src/read-file.js";
import { readWordPressVersion, findWordPressRoots } from "../src/site.js";
import { walk } from "../src/walk.js";

async function fixture(t) {
  const dir = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), ".bounds-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const site = path.join(dir, "site");
  await fs.mkdir(site);
  await fs.writeFile(path.join(site, "note.txt"), "ok");
  return { dir, site };
}

async function link(t, target, alias, type) {
  try {
    await fs.symlink(target, alias, type);
    return true;
  } catch (error) {
    if (error.code !== "EPERM") throw error;
    t.skip("Creating symbolic links is restricted.");
    return false;
  }
}

test("a missing, malformed or blank target list never defaults to the current directory", async () => {
  for (const targets of [undefined, null, [], "folder", [null], [""], ["  "], ["file", ""], Array(1)]) {
    await assert.rejects(scan(targets), TypeError);
  }
  await assert.rejects(scan(["file"], { maxBytes: 64 * 1024 ** 2 + 1 }), RangeError);
});

test("one valid target cannot hide another that was missing or invalid", async t => {
  const { dir, site } = await fixture(t);
  const result = await scan([site, path.join(dir, "missing"), site + "/../site", "https://example.invalid"]);
  assert.equal(result.stats.scanned, 1);
  assert.equal(result.stats.unreadableEntries, 3);
  assert.equal(result.coverage.status, "incomplete");
});

test("legacy link options never allow a link in a target, ancestor or child entry", async t => {
  const { dir, site } = await fixture(t);
  const alias = path.join(dir, "linked");
  if (!await link(t, site, alias, "dir")) return;
  const nested = path.join(alias, "note.txt");
  const options = { followSymlinks: true };
  assert.deepEqual(await readScanFile(nested, 16, true), { skipped: "skippedLinks" });
  for (const target of [alias, nested]) {
    const result = await scan([target], options);
    assert.equal(result.stats.scanned, 0);
    assert.equal(result.stats.skippedLinks, 1);
    assert.equal(result.coverage.status, "incomplete");
  }
  const files = [];
  for await (const file of walk(dir, options)) files.push(file.path);
  assert.deepEqual(files, [path.join(site, "note.txt")]);
  const result = await scan([dir], options);
  assert.equal(result.stats.scanned, 1);
  assert.equal(result.stats.skippedLinks, 1);
  assert.equal(result.coverage.status, "limited");
});

test("an unreadable directory makes coverage incomplete even with a readable sibling", async t => {
  const { dir, site } = await fixture(t);
  const blocked = path.join(dir, "blocked");
  await fs.mkdir(blocked);
  const open = fs.opendir;
  t.mock.method(fs, "opendir", async (name, options) => {
    if (name === blocked) throw new Error("Permission denied");
    return open(name, options);
  });
  const result = await scan([blocked, site]);
  assert.equal(result.stats.scanned, 1);
  assert.equal(result.stats.unreadableDirs, 1);
  assert.equal(result.coverage.status, "incomplete");
});

test("site metadata uses only files read in the selected tree and within the file limit", async t => {
  const { site } = await fixture(t);
  const includes = path.join(site, "wp-includes");
  const settings = path.join(site, "wp-settings.php");
  const version = path.join(includes, "version.php");
  await fs.mkdir(includes);
  await fs.writeFile(settings, "");
  await fs.writeFile(version, "$wp_version = '6.8.2';");
  assert.deepEqual((await scan([settings])).sites, []);
  assert.deepEqual((await scan([includes])).sites, []);
  assert.deepEqual((await scan([settings, includes])).sites, []);
  assert.deepEqual((await scan([site])).sites, [{ type: "wordpress", root: site, version: "6.8.2" }]);
  const limited = await scan([site], { maxBytes: 4 });
  assert.equal(limited.stats.skippedLarge, 1);
  assert.equal(limited.sites[0].version, null);
  assert.equal(limited.coverage.status, "incomplete");
  await fs.writeFile(version, "$wp_version = '6.8.2';" + " ".repeat(65536));
  assert.equal(await readWordPressVersion(site), null);
  assert.equal((await scan([site])).sites[0].version, null);
});

test("linked WordPress markers and version files cannot import metadata from outside", async t => {
  const { dir, site } = await fixture(t);
  const settings = path.join(site, "wp-settings.php");
  const includes = path.join(site, "wp-includes");
  const outside = path.join(dir, "outside");
  await fs.mkdir(outside);
  const other = path.join(outside, "version.php");
  await fs.writeFile(other, "$wp_version = '9.9.9';");
  await fs.writeFile(settings, "");
  if (!await link(t, outside, includes, "dir")) return;
  assert.deepEqual(await findWordPressRoots([site]), []);
  assert.deepEqual((await scan([site])).sites, []);
  assert.equal(await readWordPressVersion(site), null);
  await fs.unlink(includes);
  await fs.mkdir(includes);
  if (!await link(t, other, path.join(includes, "version.php"), "file")) return;
  assert.equal(await readWordPressVersion(site), null);
  assert.equal((await scan([site])).sites[0].version, null);
  await fs.unlink(settings);
  if (!await link(t, other, settings, "file")) return;
  assert.deepEqual(await findWordPressRoots([site]), []);
  assert.deepEqual((await scan([site])).sites, []);
});

test("scanBuffer requires explicit consent for source excerpts", () => {
  const body = Buffer.from("auto_prepend_file = private-example-marker.php\n");
  const original = scanBuffer("php.ini", body, { includeEvidence: true });
  assert.match(original[0].evidence, /private-example-marker/);
  for (const options of [{}, { includeEvidence: "true" }, { includeEvidence: false }]) {
    const result = scanBuffer("php.ini", body, options);
    assert.deepEqual(result.map(f => f.id), original.map(f => f.id));
    assert.ok(!result.some(f => Object.hasOwn(f, "evidence")));
    assert.doesNotMatch(JSON.stringify(result), /private-example-marker/);
  }
});

test("callbacks and raw scan results keep excerpts private by default", async t => {
  const { site } = await fixture(t);
  await fs.writeFile(path.join(site, "php.ini"), "auto_prepend_file = private-example-marker.php\n");
  for (const options of [{}, { includeEvidence: true }]) {
    const seen = [];
    const result = await scan([site], { ...options, onFile: record => seen.push(JSON.stringify(record)) });
    assert.equal(seen.length, 1);
    for (const output of [seen[0], JSON.stringify(result), toJson(result, { verbose: true })]) {
      assert.equal(output.includes("private-example-marker"), options.includeEvidence === true);
    }
    assert.doesNotMatch(toJson(result), /private-example-marker/);
  }
});

test("a nested filesystem is skipped before reading a child file or opening a folder", async t => {
  const { site } = await fixture(t);
  const nested = path.join(site, "mounted");
  const other = path.join(site, "single.txt");
  await fs.mkdir(nested);
  await fs.writeFile(path.join(nested, "inner.txt"), "ok");
  await fs.writeFile(other, "ok");
  const { lstat, open, opendir } = fs;
  const opened = [];
  const elsewhere = name => name === other || name === nested || name.startsWith(nested + path.sep);
  t.mock.method(fs, "lstat", async (name, ...args) => {
    const info = await lstat(name, ...args);
    if (elsewhere(name)) info.dev += 7;
    return info;
  });
  for (const [method, fn] of [["open", open], ["opendir", opendir]]) {
    t.mock.method(fs, method, async (name, ...args) => {
      if (elsewhere(name)) opened.push(name);
      return fn(name, ...args);
    });
  }
  const result = await scan([site]);
  assert.deepEqual(opened, []);
  assert.equal(result.stats.scanned, 1);
  assert.equal(result.stats.skippedFilesystems, 2);
  assert.equal(JSON.parse(toJson(result)).summary.skippedFilesystems, 2);
  assert.equal(result.coverage.status, "incomplete");
  assert.equal(scanExitCode(result), 2);
});

test("a changed device at file open prevents a read even for a file of equal size", async t => {
  const { site } = await fixture(t);
  const target = path.join(site, "note.txt");
  const { lstat, open } = fs;
  let hits = 0, opened = false;
  t.mock.method(fs, "lstat", async (name, ...args) => {
    const info = await lstat(name, ...args);
    if (name === target && ++hits > 1) info.dev += 7;
    return info;
  });
  t.mock.method(fs, "open", async (name, ...args) => {
    if (name === target) opened = true;
    return open(name, ...args);
  });
  const result = await scan([site]);
  assert.equal(opened, false);
  assert.equal(result.stats.scanned, 0);
  assert.equal(result.stats.skippedFilesystems, 1);
  assert.equal(result.coverage.status, "incomplete");
});

test("a separately selected folder establishes its own device boundary", async t => {
  const { dir, site } = await fixture(t);
  const second = path.join(dir, "other");
  await fs.mkdir(second);
  await fs.writeFile(path.join(second, "note.txt"), "another file");
  const { lstat, open } = fs;
  const remote = name => name === second || name.startsWith(second + path.sep);
  const adjust = info => { info.dev += 7; return info; };
  t.mock.method(fs, "lstat", async (name, ...args) => {
    const info = await lstat(name, ...args);
    return remote(name) ? adjust(info) : info;
  });
  t.mock.method(fs, "open", async (name, ...args) => {
    const handle = await open(name, ...args);
    if (remote(name)) {
      const stat = handle.stat.bind(handle);
      t.mock.method(handle, "stat", async () => adjust(await stat()));
    }
    return handle;
  });
  const result = await scan([site, second]);
  assert.equal(result.stats.scanned, 2);
  assert.equal(result.stats.skippedFilesystems, 0);
  assert.equal(result.coverage.status, "scanned");
});
