import { test } from "node:test";
import assert from "node:assert/strict";
import { coverageFor } from "../src/coverage.js";

function report(counts, minSeverity = null) {
  return {
    minSeverity,
    stats: {
      scanned: 3, skippedLarge: 0, skippedDirs: 0, skippedLinks: 0,
      skippedSpecial: 0, unreadable: 0, unreadableDirs: 0, unreadableEntries: 0,
      ignoredRules: 0, filteredFindings: 0, ...counts
    }
  };
}

test("coverage describes work done independent of the verdict", () => {
  const result = report({});
  result.flagged = [{ severity: "high" }];
  assert.deepEqual(coverageFor(result), { status: "scanned", reasons: [] });
  assert.equal(coverageFor(report({}, "low")).status, "scanned");
});

test("zero files is incomplete even if no error was reported", () => {
  assert.deepEqual(coverageFor(report({ scanned: 0 })), {
    status: "incomplete", reasons: ["No files were scanned."]
  });
});

for (const key of ["unreadable", "unreadableDirs", "unreadableEntries", "skippedLarge"]) {
  test(key + " prevents a full result", () => {
    const { status, reasons } = coverageFor(report({ [key]: 2 }));
    assert.equal(status, "incomplete");
    assert.equal(reasons.length, 1);
    assert.match(reasons[0], /2 /);
  });
}

for (const key of ["skippedDirs", "skippedLinks", "skippedSpecial", "ignoredRules", "filteredFindings"]) {
  test(key + " limits the scope of a result", () => {
    const { status, reasons } = coverageFor(report({ [key]: 1 }));
    assert.equal(status, "limited");
    assert.equal(reasons.length, 1);
    assert.match(reasons[0], /1 /);
  });
}

test("a severity filter is visible even if nothing matched", () => {
  const { status, reasons } = coverageFor(report({}, "high"));
  assert.equal(status, "limited");
  assert.match(reasons[0], /severity/);
  const filtered = coverageFor(report({ filteredFindings: 2 }, "high"));
  assert.deepEqual(filtered.reasons, ["The severity filter hid 2 findings."]);
});

test("errors take priority over limits and preserve every reason", () => {
  const result = report({ skippedLinks: 1, skippedLarge: 2, unreadableEntries: 3 });
  assert.deepEqual(coverageFor(result), {
    status: "incomplete",
    reasons: ["Could not inspect 3 entries.", "The size limit excluded 2 files.", "Skipped 1 symbolic link."]
  });
});

test("old, malformed and missing counts cannot imply coverage or inject text", () => {
  const partial = report({});
  delete partial.stats.unreadableDirs;
  const invalid = [null, 1.5, -1, "sample\npath", Infinity, NaN, Number.MAX_SAFE_INTEGER + 1];
  for (const result of [undefined, {}, partial, ...invalid.map(n => report({ skippedLinks: n }))]) {
    const { status, reasons } = coverageFor(result);
    assert.equal(status, "incomplete");
    assert.deepEqual(reasons, ["Some scan counts are missing or invalid."]);
  }
});
