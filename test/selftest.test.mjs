import { test } from "node:test";
import assert from "node:assert/strict";
import { selfTest } from "../src/selftest.js";

test("the synchronous self-test checks one match and its one-byte control", () => {
  const result = selfTest();
  assert.equal(result.passed, true);
  assert.equal(result.checks.length, 2);
  assert.match(result.checks[0].name, /SHA-256/);
  assert.match(result.checks[1].name, /one byte/);
  for (const check of result.checks) {
    assert.deepEqual(Object.keys(check).sort(), ["name", "ok"]);
    assert.equal(check.ok, true);
  }
  assert.match(result.note, /in memory/);
  assert.match(result.note, /does not scan your files/);
  assert.deepEqual(selfTest(), result);
});
