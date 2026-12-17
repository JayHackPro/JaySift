import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as api from "../src/index.js";
import { scan, scanBuffer } from "../src/scanner.js";
import { comparisonOutput } from "../src/review.js";
import { formatHuman, toJson } from "../src/report.js";
import { readWordPressVersion } from "../src/site.js";
import * as heuristics from "../src/heuristics.js";
import { setColor } from "../src/colors.js";

setColor(false);
const ROOT = fileURLToPath(new URL("../", import.meta.url));
const MEDIA = "heuristic.php_in_media";
const UPLOADS = "heuristic.exec_in_uploads";
// Prints one word. The scanner flags the shape, and nothing here is run.
const SAMPLE = "<?php eval(base64_decode('ZWNobyAnaGVsbG8nOw=='));\n";

async function site(t, files) {
  const base = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), "sift-review-"));
  t.after(() => fs.rm(base, { recursive: true, force: true }));
  for (const [name, body] of Object.entries(files)) {
    await fs.mkdir(path.dirname(path.join(base, name)), { recursive: true });
    await fs.writeFile(path.join(base, name), body);
  }
  return base;
}

test("comparison JSON carries no raw terminal controls", () => {
  const name = "a\u009b\u202e\u{e0001}.php";
  const { output } = comparisonOutput({ status: "different", unchanged: 0, added: [name], removed: [], changed: [], skipped: 0 }, "0.0.0", true);
  assert.doesNotMatch(output, /[\x7f-\x9f\p{Cf}\p{Zl}\p{Zp}]/u);
  assert.deepEqual(JSON.parse(output).added, [name]);
});

test("three chance bytes in an image do not make a critical finding", () => {
  const noise = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0x00]), Buffer.from("<?="), Buffer.from([0x8f, 0x01, 0xe2, 0x90])]);
  const found = scanBuffer("photo.jpg", noise).find(f => f.id === MEDIA);
  assert.equal(found.severity, "low");
  for (const tag of ["<?= 'hello' ?>", "<?php echo 'hello';", "<?PHP echo 'hello';"]) {
    const body = Buffer.concat([noise.subarray(0, 4), Buffer.from(tag)]);
    assert.equal(scanBuffer("photo.jpg", body).find(f => f.id === MEDIA).severity, "critical", tag);
  }
});

test("a file hidden by the severity filter is not counted as unmatched", async t => {
  const root = await site(t, { "x.php": "<?php echo `date`;\n", "plain.php": "<?php echo 'a';\n" });
  const all = await scan([root]);
  assert.notEqual(all.flagged[0].severity, "critical", "the sample must sit below the filter used here");
  const result = await scan([root], { minSeverity: "critical" });
  assert.equal(result.stats.clean, 1);
  assert.equal(result.stats.filteredFiles, 1);
});

test("line lookups agree with counting from the top", () => {
  const text = "a\n\nbc\r\nd";
  for (let i = 0; i <= text.length; i++) assert.equal(heuristics.lineIndex(text)(i), text.slice(0, i).split("\n").length);
  assert.equal(heuristics.countBefore([1, 3, 3, 9], 3), 1);
  assert.equal(heuristics.countBefore([], 3), 0);
});

test("many ordinary backtick commands do not stall a scan", () => {
  const body = Buffer.from("<?php\n" + "`date`;\n".repeat(60_000));
  const started = performance.now();
  assert.ok(scanBuffer("dates.php", body).length);
  assert.ok(performance.now() - started < 3000);
});

test("a site copy kept in an uploads folder is not flagged for where it is", async t => {
  const base = await site(t, {
    "uploads/copy/index.php": "<?php echo 'a';\n",
    "uploads/copy/uploads/b.php": "<?php echo 'b';\n"
  });
  const result = await scan([path.join(base, "uploads", "copy")]);
  const hits = result.flagged.filter(r => r.findings.some(f => f.id === UPLOADS));
  assert.deepEqual(hits.map(r => path.basename(r.path)), ["b.php"]);
});

test("a capped count says so", () => {
  const found = scanBuffer("x.php", Buffer.from(SAMPLE + SAMPLE.replace("<?php ", "").repeat(40))).find(f => f.matchesCapped);
  assert.equal(found?.matches, 25);
});

test("a directive split over two lines in .htaccess is still read", () => {
  const one = scanBuffer(".htaccess", Buffer.from("AddType application/x-httpd-php .jpg\n")).map(f => f.id);
  const two = scanBuffer(".htaccess", Buffer.from("AddType application/x-httpd-php \\\n.jpg\n")).map(f => f.id);
  assert.ok(one.length);
  assert.deepEqual(two, one);
});

test("server settings are read even when a null byte comes first", () => {
  const body = "AddType application/x-httpd-php .jpg\n";
  const plain = scanBuffer(".htaccess", Buffer.from(body)).map(f => f.id);
  assert.deepEqual(scanBuffer(".htaccess", Buffer.from("# \0\n" + body)).map(f => f.id), plain);
});

test("a path under a system alias keeps its folder in the report", { skip: process.platform !== "darwin" }, async t => {
  const base = await site(t, { "one/index.php": SAMPLE, "two/index.php": SAMPLE });
  const alias = base.replace(/^\/private/, "");
  assert.notEqual(alias, base);
  const text = formatHuman(await scan([alias]));
  assert.match(text, /one\/index\.php/);
  assert.match(text, /two\/index\.php/);
});

test("a file the PHP reader gives up on leaves the scan incomplete", async t => {
  // Ordinary strings, nested far deeper than the reader can follow.
  const depth = 100_000;
  const root = await site(t, { "deep.php": "<?php echo " + '"{$a['.repeat(depth) + "1" + ']}"'.repeat(depth) + ";\n" });
  const result = await scan([root]);
  assert.equal(result.stats.partialAnalysis, 1);
  assert.equal(result.coverage.status, "incomplete");
  const cli = spawnSync(process.execPath, [path.join(ROOT, "bin", "jaysift.js"), root], { encoding: "utf8", env: { NO_COLOR: "1" } });
  assert.equal(cli.status, 2);
  assert.match(cli.stdout, /Could not fully analyze 1 file/);
});

test("the command works when its files were installed as hard links", async t => {
  const base = await site(t, { "site/index.php": "<?php echo 'a';\n" });
  const pkg = path.join(base, "pkg");
  for (const dir of ["bin", "src"]) await fs.cp(path.join(ROOT, dir), path.join(pkg, dir), { recursive: true });
  await fs.copyFile(path.join(ROOT, "package.json"), path.join(base, "store.json"));
  await fs.link(path.join(base, "store.json"), path.join(pkg, "package.json"));
  for (const args of [["--version"], [path.join(base, "site")]]) {
    const cli = spawnSync(process.execPath, [path.join(pkg, "bin", "jaysift.js"), ...args], { encoding: "utf8", env: { NO_COLOR: "1" } });
    assert.equal(cli.status, 0, cli.stderr);
  }
});

test("the WordPress version helper stays on one filesystem", async t => {
  const root = await site(t, { "wp-includes/version.php": "<?php $wp_version = '6.8.2';\n" });
  assert.equal(await readWordPressVersion(root), "6.8.2");
  const { lstat } = fs;
  t.mock.method(fs, "lstat", async (name, ...rest) => {
    const info = await lstat(name, ...rest);
    if (name === root) info.dev += 1;
    return info;
  });
  assert.equal(await readWordPressVersion(root), null);
});

test("only the listed building blocks return excerpts or digests", async () => {
  const blocks = ["matchHash", "runHeuristics", "runPhpCalls", "runPhpFlow", "runServerConfigChecks"];
  // Decide whether a new export can return file contents before adding it here.
  const others = ["DEFAULT_SKIP_DIRS", "KNOWN_BAD", "RULES", "SERIOUS_FROM", "SEVERITIES", "SEVERITY_RANK",
    "SITE_ROLES", "banner", "classifySiteFile", "compareCopies", "countSiteRoles", "countVerdicts", "coverageFor",
    "findWordPressRoots", "formatHuman", "kindForPath", "parseHashList", "readPhp", "readWordPressVersion",
    "rulesForKind", "scan", "scanBuffer", "selfTest", "sha256", "shannonEntropy", "skipDirsWithout",
    "summaryLine", "toJson", "topSeverity", "verdictFor", "walk", "worstSeverity"];
  assert.deepEqual(Object.keys(api).sort(), [...blocks, ...others].sort());
  const source = await fs.readFile(path.join(ROOT, "src", "index.js"), "utf8");
  const note = /\/\/ Building blocks\.[^]*?(?=\nexport)/.exec(source)?.[0] ?? "";
  for (const name of blocks) assert.match(note, new RegExp("\\b" + name + "\\b"));
});

test("two files that share a file number are both read", async t => {
  const root = await site(t, { "a.php": SAMPLE, "b.php": SAMPLE });
  const same = info => {
    if (info.isFile()) info.ino = 7;
    return info;
  };
  const { lstat, open } = fs;
  t.mock.method(fs, "lstat", async (...args) => same(await lstat(...args)));
  t.mock.method(fs, "open", async (...args) => {
    const handle = await open(...args);
    return {
      stat: async () => same(await handle.stat()),
      read: (...rest) => handle.read(...rest),
      close: () => handle.close()
    };
  });
  const result = await scan([root]);
  assert.deepEqual(result.flagged.map(r => path.basename(r.path)), ["a.php", "b.php"]);
  assert.equal(result.stats.duplicates, 0);
});

test("a scan that stops early names the folders to scan next", async t => {
  const root = await site(t, { "one/a.txt": "a", "two/b.txt": "b", "three/c.txt": "c" });
  const result = await scan([root], { limits: { entries: 4 } });
  assert.equal(result.stats.limitReached, "entries");
  assert.deepEqual(result.unfinished.paths.map(p => path.basename(p)).sort(), ["one", "three", "two"]);
  assert.deepEqual(JSON.parse(toJson(result)).summary.unfinished, result.unfinished);
  assert.match(formatHuman(result), /Scan these separately:\n(?: {4}(?:one|two|three)\n){3}/);
  const rest = await scan(result.unfinished.paths);
  assert.equal(rest.stats.scanned, 3);
  assert.deepEqual(rest.unfinished, { count: 0, paths: [] });
});

test("a long list of unfinished folders is shortened, and later targets are on it", async t => {
  const many = await site(t, Object.fromEntries(Array.from({ length: 25 }, (_, i) => ["d" + i + "/a.txt", "a"])));
  const long = await scan([many], { limits: { entries: 26 } });
  assert.equal(long.unfinished.count, 25);
  assert.equal(long.unfinished.paths.length, 20);
  assert.match(formatHuman(long), /and 5 more/);
  const two = await site(t, { "a.txt": "abc", "b.txt": "abc" });
  const files = ["a.txt", "b.txt"].map(name => path.join(two, name));
  const result = await scan(files, { limits: { readBytes: 3 } });
  assert.deepEqual(result.unfinished, { count: 1, paths: [files[1]] });
});

test("a callback gets its own copy, is waited for, and can stop the scan", async t => {
  const root = await site(t, { "x.php": SAMPLE });
  let finished = false;
  const result = await scan([root], {
    onFile: async record => {
      await new Promise(resolve => setTimeout(resolve, 20));
      record.path = "changed";
      record.findings.length = 0;
      finished = true;
    }
  });
  assert.ok(finished);
  assert.equal(path.basename(result.flagged[0].path), "x.php");
  assert.ok(result.flagged[0].findings.length);
  await assert.rejects(scan([root], { onFile: async () => { throw new Error("stop here"); } }), /stop here/);
});

test("the pictures do not advertise removed commands or promises", async () => {
  const dir = path.join(ROOT, "docs", "assets");
  const pictures = (await fs.readdir(dir)).filter(name => name.endsWith(".svg"));
  assert.deepEqual(pictures.sort(), ["hero.svg", "scan.svg", "social-preview.svg"]);
  for (const name of pictures) {
    const text = await fs.readFile(path.join(dir, name), "utf8");
    assert.doesNotMatch(text, /npx|npm i|quarantin|never deleted|remove web malware|zero dependencies/i, name);
    assert.match(text, /Version 2 beta/, name);
    assert.match(text, /Never changes a file/, name);
  }
});

test("CI starts at the oldest Node version the package supports", async () => {
  const { engines } = JSON.parse(await fs.readFile(path.join(ROOT, "package.json"), "utf8"));
  const workflow = await fs.readFile(path.join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
  const tested = JSON.parse(/^\s*node: (\[.+\])$/m.exec(workflow)[1]).map(v => parseInt(v, 10));
  assert.equal(engines.node, ">=22");
  assert.equal(Math.min(...tested), 22);
});
