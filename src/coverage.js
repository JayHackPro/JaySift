/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */
// Describe what was examined separately from the severity of any findings.
// Only trusted labels and integer counts belong in these lines.
const gaps = [
  ["unreadable", "Could not read", "file"],
  ["unreadableDirs", "Could not open", "folder"],
  ["unreadableEntries", "Could not inspect", "entry", "entries"],
  ["skippedLarge", "The size limit excluded", "file"]
];

const exclusions = [
  ["skippedDirs", "Skipped", "excluded folder"],
  ["skippedLinks", "Skipped", "symbolic link"],
  ["skippedSpecial", "Skipped", "special file"],
  ["ignoredRules", "The scan excluded", "rule"],
  ["filteredFindings", "The severity filter hid", "finding"]
];

const limitReason = {
  entries: "The scan reached the entry limit.",
  depth: "The scan reached the folder depth limit.",
  pathBytes: "The scan reached the total path length limit.",
  readBytes: "The scan reached the total file size limit.",
  findings: "The report reached the findings limit. More matches may exist."
};

export function coverageFor(result) {
  const stats = result?.stats;
  const reasons = [];
  let missing = false;
  const count = key => {
    const n = stats?.[key];
    if (Number.isSafeInteger(n) && n >= 0) return n;
    missing = true;
    return null;
  };
  const describe = ([key, message, singular, plural = singular + "s"]) => {
    const n = count(key);
    if (n) reasons.push(`${message} ${n} ${n === 1 ? singular : plural}.`);
  };

  if (count("scanned") === 0) reasons.push("No files were scanned.");
  gaps.forEach(describe);
  // Older reports did not carry these counters. Validate them when present.
  if (stats && Object.hasOwn(stats, "skippedHardlinks")) {
    describe(["skippedHardlinks", "Skipped", "file with multiple hard links", "files with multiple hard links"]);
  }
  if (stats && Object.hasOwn(stats, "skippedFilesystems")) {
    describe(["skippedFilesystems", "Skipped", "entry on another filesystem", "entries on another filesystem"]);
  }
  if (stats && Object.hasOwn(stats, "partialAnalysis")) {
    describe(["partialAnalysis", "Could not fully analyze", "file"]);
  }
  if (stats && Object.hasOwn(stats, "duplicates")) count("duplicates");
  if (stats?.limitReached != null) {
    const key = stats.limitReached;
    if (typeof key === "string" && Object.hasOwn(limitReason, key)) reasons.push(limitReason[key]);
    else missing = true;
  }
  const incomplete = reasons.length > 0;
  exclusions.forEach(describe);
  if (result?.minSeverity && result.minSeverity !== "low" && !stats?.filteredFindings) {
    reasons.push("A minimum severity filter was active.");
  }
  if (missing) reasons.push("Some scan counts are missing or invalid.");
  const status = missing || incomplete ? "incomplete" : reasons.length ? "limited" : "scanned";
  return { status, reasons };
}
