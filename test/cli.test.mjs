import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const BIN = fileURLToPath(new URL("../bin/jaysift.js", import.meta.url));
const MATCH = "<?php exit; eval(base64_decode(''));";

function run(args, opts = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf8",
    env: { NO_COLOR: "1" },
    ...opts
  });
}

test("--version prints a semver and exits 0", () => {
  const r = run(["--version"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout.trim(), /^\d+\.\d+\.\d+(?:-[0-9a-z.]+)?$/);
});

test("--help describes offline review and the exit codes", () => {
  const r = run(["--help"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Usage/);
  assert.match(r.stdout, /--compare/);
  assert.match(r.stdout, /Exit 2 .*limited scan/i);
  assert.doesNotMatch(r.stdout, /--(?:quarantine|vault|restore|list|dry-run|yes|purge|follow-symlinks)\b|-q\b/);
});

test("--banner describes website file review", () => {
  const r = run(["--banner"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /JaySift\s+·\s+website file review/);
});

test("an unknown option fails with exit code 2", () => {
  const r = run(["--wat"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /unknown option/);
});

test("removed options fail before checking the site, hash list or vault", async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "sift-rejected-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const file = path.join(dir, "private-site.txt");
  const vault = path.join(dir, "private-store");
  const hashes = path.join(dir, "missing-hashes.txt");
  await fs.writeFile(file, "private example");
  const original = await fs.stat(file, { bigint: true });
  const requests = [
    ["--quarantine"], ["-q"], ["--quarantine-severity", "low"], ["--restore"],
    ["--purge"], ["--list"], ["--vault", vault], ["--yes"], ["--dry-run"],
    ["--follow-symlinks"], ["-q", "--dry-run"], ["--quarantine", "--dry-run"],
    ["--restore", "--dry-run", "--vault", vault], ["--list", "--vault", vault],
    ["--purge", "--yes", "--dry-run"], ["--vault=" + vault], ["--quarantine=false"]
  ];
  // A missing hash list and a real target distinguish argument rejection
  // from a failed read or a report produced before the error.
  for (const options of requests) {
    const r = run(["--json", file, "--hashes", hashes, ...options], { cwd: dir });
    assert.equal(r.status, 2, options.join(" "));
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /unknown option/i);
    assert.ok(!r.stderr.includes(dir));
    assert.doesNotMatch(r.stderr, /private-site|private-store|private example|missing-hashes|hash list/i);
  }
  assert.deepEqual(await fs.readdir(dir), ["private-site.txt"]);
  assert.equal((await fs.stat(file, { bigint: true })).ctimeNs, original.ctimeNs);
  assert.equal(await fs.readFile(file, "utf8"), "private example");
});

test("other actions cannot bypass option validation", () => {
  for (const args of [
    ["--help", "-q"], ["--version", "--restore"], ["--banner", "--list"],
    ["--selftest", "--vault", "store"], ["--compare", "base", "site", "--purge", "--yes"],
    ["--compare", "base", "site", "--follow-symlinks"], ["--dry-run", "--help"]
  ]) {
    const r = run(args);
    assert.equal(r.status, 2, args.join(" "));
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /unknown option/i);
  }
});

test("a complete scan with no findings exits 0", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "sift-sample-"));
  try {
    await fs.writeFile(path.join(dir, "ok.js"), "export const x = 1;");
    const r = run([dir]);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /No matching findings/);
    assert.doesNotMatch(r.stdout, /no malware|clean/i);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("a matching file exits 1 and names the rule", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "jaysift-cli-bad-"));
  try {
    const f = path.join(dir, "x.php");
    await fs.writeFile(f, MATCH);
    const r = run([f]);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /CRITICAL/);
    assert.match(r.stdout, /Obfuscated eval/);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("--json emits valid, structured output", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "jaysift-cli-json-"));
  try {
    await fs.writeFile(path.join(dir, "x.php"), MATCH);
    const r = run([dir, "--json"]);
    assert.equal(r.status, 1);
    const data = JSON.parse(r.stdout);
    assert.equal(data.tool, "JaySift");
    assert.equal(data.vendor, "JayHackPro");
    assert.equal(data.summary.infected, 1);
    assert.ok(data.infected[0].findings.length >= 1);
    assert.equal(data.summary.coverage.status, "scanned");
    assert.ok(!Object.hasOwn(data.flagged[0].findings[0], "evidence"));
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("--selftest reports both hash checks in text and JSON", () => {
  const r = run(["--selftest"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^Both hash checks passed\./);
  const json = run(["--selftest", "--json"]);
  assert.equal(json.status, 0);
  const result = JSON.parse(json.stdout);
  assert.equal(result.passed, true);
  assert.deepEqual(result.checks.map(check => check.ok), [true, true]);
});

test("a missing target fails cleanly with exit 2", () => {
  const r = run(["/no/such/path/really-not-here"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /no such file or folder/);
});

test("a website address is refused with an explanation, not a confusing file error", () => {
  for (const target of ["https://example.com", "http://example.com/wp-admin/", "example.com", "www.example.com/blog"]) {
    const r = run([target]);
    assert.equal(r.status, 2, target);
    assert.match(r.stderr, /scans files on disk/, target);
    assert.match(r.stderr, /cannot connect to/, target);
    assert.match(r.stderr, /offline copy/, target);
    assert.doesNotMatch(r.stderr, /no such file or folder/, target);
  }
});

test("--include scans a folder that is skipped by name", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "jaysift-cli-include-"));
  try {
    await fs.mkdir(path.join(dir, "vendor"));
    await fs.writeFile(path.join(dir, "ok.php"), "<?php echo 1;");
    await fs.writeFile(path.join(dir, "vendor", "example.php"), MATCH);

    const skipped = run([dir, "--json"]);
    assert.equal(skipped.status, 2);
    const a = JSON.parse(skipped.stdout);
    assert.equal(a.summary.skippedDirs, 1);
    assert.deepEqual(a.summary.skippedDirNames, ["vendor"]);

    const included = run([dir, "--json", "--include", "vendor"]);
    assert.equal(included.status, 1);
    const b = JSON.parse(included.stdout);
    assert.equal(b.summary.skippedDirs, 0);
    assert.equal(b.summary.infected, 1);

    const human = run([dir]);
    assert.equal(human.status, 2);
    assert.match(human.stdout, /Excluded folders: vendor/);
    assert.equal(a.summary.coverage.status, "limited");

    await fs.writeFile(path.join(dir, "match.php"), MATCH);
    const partial = run([dir, "--json"]);
    assert.equal(partial.status, 1);
    assert.equal(JSON.parse(partial.stdout).summary.coverage.status, "limited");
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("the report identifies WordPress files and warns about removing required files", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "jaysift-cli-wp-"));
  try {
    await fs.mkdir(path.join(dir, "wp-includes"));
    await fs.writeFile(path.join(dir, "wp-settings.php"), "<?php // settings");
    await fs.writeFile(path.join(dir, "wp-includes", "version.php"), "<?php $wp_version = '6.8.2';");
    await fs.writeFile(path.join(dir, "wp-config.php"), MATCH);

    const human = run([dir]);
    assert.equal(human.status, 1);
    assert.match(human.stdout, /WordPress 6\.8\.2 at /);
    assert.match(human.stdout, /\[wordpress config\]/);
    assert.match(human.stdout, /in this WordPress site's folders/);
    assert.match(human.stdout, /can take your site offline/);

    const json = JSON.parse(run([dir, "--json"]).stdout);
    assert.equal(json.sites[0].version, "6.8.2");
    assert.equal(json.infected[0].site.role, "config");
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("empty and size-limited scans never give a successful all-clear", async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "sift-empty-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  for (const contents of ["", "sample"]) {
    if (contents) await fs.writeFile(path.join(dir, "test.txt"), contents);
    const args = [dir, "--max-size", "0.000001"];
    const r = run(args);
    assert.equal(r.status, 2);
    assert.match(r.stdout, /Incomplete scan/);
    assert.doesNotMatch(r.stdout + r.stderr, /no malware|clean|no matching findings/i);
    const json = run([...args, "--json"]);
    assert.equal(json.status, 2);
    assert.equal(JSON.parse(json.stdout).summary.coverage.status, "incomplete");
  }
});

test("incomplete coverage takes precedence over a finding", async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "sift-incomplete-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  await fs.writeFile(path.join(dir, "match.php"), MATCH);
  await fs.writeFile(path.join(dir, "large.txt"), "x".repeat(200));
  const result = run([dir, "--max-size", "0.0001", "--json"]);
  assert.equal(result.status, 2);
  const report = JSON.parse(result.stdout);
  assert.equal(report.summary.coverage.status, "incomplete");
  assert.equal(report.summary.skippedLarge, 1);
  assert.equal(report.summary.flagged, 1);
});

test("compare mode reports changes without reading them as a scanner verdict", async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "sift-copies-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const roots = ["archive", "snapshot"].map(name => path.join(dir, name));
  for (const root of roots) {
    await fs.mkdir(root);
    await fs.writeFile(path.join(root, "page.txt"), "hello");
  }
  const args = ["--compare", ...roots, "--json"];
  assert.equal(run(args).status, 0);
  await fs.writeFile(path.join(roots[1], "page.txt"), "welcome");
  const diff = run(args);
  assert.equal(diff.status, 1);
  const report = JSON.parse(diff.stdout);
  assert.deepEqual(report.changed, ["page.txt"]);
  assert.ok(!report.infected);
  assert.equal(run([...args, "--purge"]).status, 2);
  assert.equal(run(["--compare", roots[0]]).status, 2);
});

test("a missing path never scans the working directory", () => {
  const r = run([]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /No scan started/);
  assert.equal(r.stdout, "");
});

test("only --verbose exposes the marked line in CLI text and JSON", async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "jaysift-cli-excerpts-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  await fs.writeFile(path.join(dir, "php.ini"), "auto_prepend_file = private-example-marker.php\n");
  for (const format of [[], ["--json"]]) {
    const quiet = run([dir, ...format]);
    const verbose = run([dir, ...format, "--verbose"]);
    assert.equal(quiet.status, 1);
    assert.equal(verbose.status, 1);
    assert.doesNotMatch(quiet.stdout + quiet.stderr, /private-example-marker/);
    assert.doesNotMatch(verbose.stderr, /private-example-marker/);
    assert.match(verbose.stdout, /private-example-marker/);
  }
});
