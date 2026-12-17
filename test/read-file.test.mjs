import { test } from "node:test";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import path from "node:path";
import os from "node:os";
import { readScanFile } from "../src/read-file.js";

// Temporary files contain only synthetic data and never leave this test directory.
async function fixture(t, bytes) {
  const dir = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), ".read-test-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const file = path.join(dir, "sample.txt");
  await fs.writeFile(file, bytes, { mode: 0o600 });
  return file;
}

test("reads no more than the inclusive limit and preserves every byte", async t => {
  const input = Buffer.from([65, 0, 66, 255]);
  const file = await fixture(t, input);
  assert.deepEqual(await readScanFile(file, 3), { skipped: "skippedLarge" });
  assert.deepEqual((await readScanFile(file, 4)).buffer, input);
  assert.deepEqual(await fs.readFile(file), input);
});

test("an empty file still returns a buffer", async t => {
  const file = await fixture(t, "");
  assert.equal((await readScanFile(file, 1)).buffer.length, 0);
});

test("size limits must be whole bytes from one through 64 MiB", async () => {
  for (const size of [NaN, -1, 0, 0.5, Infinity, "1", 64 * 1024 ** 2 + 1, Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(readScanFile("unused", size), RangeError);
  }
});

test("a disappeared file reports a failure", async t => {
  const file = await fixture(t, "A");
  await fs.unlink(file);
  await assert.rejects(readScanFile(file, 1), { code: "ENOENT" });
});

test("the default reader refuses a symbolic link to a regular file", async t => {
  const file = await fixture(t, "A");
  const link = file + ".link";
  try { await fs.symlink(file, link); }
  catch (err) {
    if (err.code === "EPERM") return t.skip("Creating symbolic links is restricted.");
    throw err;
  }
  try {
    assert.deepEqual(await readScanFile(link, 1), { skipped: "skippedLinks" });
  } catch (err) {
    assert.ok(["ELOOP", "EMLINK", "EFTYPE"].includes(err.code));
  }
});

test("losing bytes mid-read returns no partial buffer and closes the file", async t => {
  const file = await fixture(t, "abcdefgh");
  const info = await fs.lstat(file);
  let closed = false;
  const handle = {
    async stat() { return info; },
    async read() { return { bytesRead: 0 }; },
    async close() { closed = true; }
  };
  t.mock.method(fs, "open", async () => handle);
  assert.deepEqual(await readScanFile(file, 8), { skipped: "unreadable" });
  assert.ok(closed);
});

test("a same-size replacement invalidates the snapshot", async t => {
  const file = await fixture(t, "abcd");
  const info = await fs.lstat(file);
  let reads = 0;
  const handle = {
    async stat() { return info; },
    async read() {
      if (++reads === 2) {
        await fs.rename(file, file + ".before");
        await fs.writeFile(file, "efgh");
      }
      return { bytesRead: 2 };
    },
    async close() {}
  };
  t.mock.method(fs, "open", async () => handle);
  assert.deepEqual(await readScanFile(file, 4), { skipped: "unreadable" });
  assert.equal(reads, 2);
});
