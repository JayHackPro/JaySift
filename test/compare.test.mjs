import test from "node:test";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { compareCopies } from "../src/compare.js";

const posix = { skip: process.platform === "win32" };

async function copies(t) {
  const dir = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), "compare-test-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const before = path.join(dir, "reference");
  const after = path.join(dir, "site");
  for (const root of [before, after]) {
    await fs.mkdir(root);
    await fs.writeFile(path.join(root, "title.txt"), "Example");
  }
  return [before, after];
}

function incomplete(result) {
  assert.equal(result.status, "incomplete");
  assert.ok(result.skipped > 0);
  assert.deepEqual(result.added, []);
  assert.deepEqual(result.removed, []);
}

test("compares hidden files, empty files and multiple chunks without writing", async (t) => {
  const roots = await copies(t);
  for (const dir of roots) {
    await fs.writeFile(path.join(dir, ".settings"), "");
    await fs.writeFile(path.join(dir, "large.bin"), Buffer.alloc(150_000, 32));
  }
  const file = path.join(roots[1], "large.bin");
  const initial = await fs.stat(file, { bigint: true });
  assert.deepEqual(await compareCopies(...roots), {
    status: "unchanged", unchanged: 3, added: [], removed: [], changed: [], skipped: 0
  });
  assert.equal((await fs.stat(file, { bigint: true })).ctimeNs, initial.ctimeNs);
  assert.deepEqual(await fs.readFile(file), Buffer.alloc(150_000, 32));
  assert.deepEqual(await fs.readdir(roots[0]).then(names => names.sort()),
    [".settings", "large.bin", "title.txt"]);
});

test("finds additions, removals and same-size changes in stable relative order", async (t) => {
  const [a, b] = await copies(t);
  for (const dir of [a, b]) await fs.mkdir(path.join(dir, "photos"));
  await fs.writeFile(path.join(a, "photos", "1.bin"), Buffer.from([0, 1, 2]));
  await fs.writeFile(path.join(b, "photos", "1.bin"), Buffer.from([0, 2, 1]));
  await fs.writeFile(path.join(a, "old.txt"), "old");
  for (const name of ["y", "a"]) await fs.writeFile(path.join(b, name), "new");
  const expected = {
    status: "different", unchanged: 1, added: ["a", "y"], removed: ["old.txt"],
    changed: ["photos/1.bin"], skipped: 0
  };
  assert.deepEqual(await compareCopies(a, b), expected);
  assert.deepEqual(await compareCopies(a, b), expected);
  assert.deepEqual(await compareCopies(b, a), { ...expected, added: ["old.txt"], removed: ["a", "y"] });
});

test("rejects ambiguous paths on either side before reading either copy", async t => {
  const [a, b] = await copies(t);
  const lstat = fs.lstat;
  let inspected = false;
  fs.lstat = () => { inspected = true; throw new Error("Unexpected path"); };
  t.after(() => { fs.lstat = lstat; });
  const parentSegment = [a, "..", path.basename(b)].join(path.sep);
  for (const bad of [undefined, "", false, "\0", parentSegment, path.parse(b).root,
    "file://" + b, "https://example.invalid/site", "//example.invalid/share", "D:relative"]) {
    incomplete(await compareCopies(a, bad));
    incomplete(await compareCopies(bad, a));
  }
  assert.equal(inspected, false);
});

test("rejects invalid, identical and overlapping folders in either order", async (t) => {
  const [a, b] = await copies(t);
  const sub = path.join(a, "part");
  await fs.mkdir(sub);
  await fs.writeFile(path.join(sub, "title.txt"), "Example");
  const open = fs.opendir;
  let opened = false;
  fs.opendir = () => { opened = true; throw new Error("Unexpected traversal"); };
  t.after(() => { fs.opendir = open; });
  for (const bad of [path.join(b, "missing"), path.join(b, "title.txt"), a, a + path.sep + ".",
    sub, path.dirname(a), path.join(path.dirname(a), "REFERENCE", "part")]) {
    incomplete(await compareCopies(a, bad));
    incomplete(await compareCopies(bad, a));
  }
  assert.equal(opened, false);
});

test("stops at linked ancestors before inspecting the target", posix, async t => {
  const [a, b] = await copies(t);
  const alias = path.join(path.dirname(b), "alias");
  await fs.symlink(path.dirname(b), alias);
  const throughAlias = path.join(alias, path.basename(b));
  const lstat = fs.lstat;
  let descended = false;
  fs.lstat = (file, ...args) => {
    if (file === throughAlias || file === b) descended = true;
    return lstat(file, ...args);
  };
  t.after(() => { fs.lstat = lstat; });
  incomplete(await compareCopies(a, throughAlias));
  incomplete(await compareCopies(throughAlias, a));
  assert.equal(descended, false);
});

test("discards a stale match if the reference changes while reading the site", async t => {
  const [a, b] = await copies(t);
  const open = fs.open;
  let edited = false;
  fs.open = async (file, ...args) => {
    if (file === path.join(b, "title.txt")) {
      await fs.writeFile(path.join(a, "title.txt"), "Edited during comparison");
      edited = true;
    }
    return open(file, ...args);
  };
  t.after(() => { fs.open = open; });
  const result = await compareCopies(a, b);
  assert.equal(edited, true);
  incomplete(result);
  assert.equal(result.unchanged, 0);
  assert.deepEqual(result.changed, []);
});

test("requires at least one regular file on each side", async (t) => {
  const [a, b] = await copies(t);
  await fs.unlink(path.join(a, "title.txt"));
  incomplete(await compareCopies(a, b));
  incomplete(await compareCopies(b, a));
  await fs.unlink(path.join(b, "title.txt"));
  incomplete(await compareCopies(a, b));
});

test("does not follow linked roots, files or directory loops", posix, async (t) => {
  const [a, b] = await copies(t);
  const alias = path.join(path.dirname(b), "alias");
  await fs.symlink(b, alias);
  incomplete(await compareCopies(a, alias));
  await fs.symlink(b, path.join(b, "loop"));
  await fs.symlink(path.join(a, "title.txt"), path.join(b, "redirected.txt"));
  await fs.writeFile(path.join(a, "redirected.txt"), "Example");
  await fs.writeFile(path.join(b, "title.txt"), "Updated");
  const result = await compareCopies(a, b);
  incomplete(result);
  assert.equal(result.skipped, 2);
  assert.deepEqual(result.changed, ["title.txt"]);
  assert.equal(result.unchanged, 0);
});

test("skips files with other hard links", async (t) => {
  const [a, b] = await copies(t);
  await fs.link(path.join(a, "title.txt"), path.join(b, "linked"));
  incomplete(await compareCopies(a, b));
});

test("refuses to infer deletion when a file exceeds the size limit", async (t) => {
  const [a, b] = await copies(t);
  await fs.truncate(path.join(b, "title.txt"), 64 * 1024 ** 2 + 1);
  incomplete(await compareCopies(a, b));
});

test("stops before traversing excessively deep trees", async (t) => {
  const [a, b] = await copies(t);
  const deep = path.join(b, ...Array(65).fill("d"));
  await fs.mkdir(deep, { recursive: true });
  await fs.writeFile(path.join(deep, "extra"), "Example");
  incomplete(await compareCopies(a, b));
});

test("inaccessible entries never count as removed", {
  skip: process.platform === "win32" || process.getuid?.() === 0
}, async (t) => {
  const [a, b] = await copies(t);
  const file = path.join(b, "title.txt");
  await fs.chmod(file, 0);
  try {
    incomplete(await compareCopies(a, b));
  } finally {
    await fs.chmod(file, 0o600);
  }
});

test("keeps untrusted path characters in data without leaking absolute paths or contents", posix, async (t) => {
  const [a, b] = await copies(t);
  const name = "two\nlines.txt";
  await fs.writeFile(path.join(b, name), "private text");
  const result = await compareCopies(a, b);
  assert.deepEqual(result.added, [name]);
  const encoded = JSON.stringify(result);
  assert.ok(!encoded.includes(a) && !encoded.includes(b));
  assert.ok(!encoded.includes("private text") && !encoded.includes("\n"));
});
