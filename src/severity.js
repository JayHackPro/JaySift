/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */

// Severity determines review order. Confirm a finding against the site's
// expected code before drawing conclusions about a file.
export const SEVERITIES = ["critical", "high", "medium", "low"];
export const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

/** Review high and critical findings first. */
export const SERIOUS_FROM = "high";

/** The worst severity among a file's findings, or null if there are none. */
export function topSeverity(findings) {
  let top = null;
  for (const f of findings || []) {
    if ((SEVERITY_RANK[f.severity] || 0) > (SEVERITY_RANK[top] || 0)) top = f.severity;
  }
  return top;
}

/** Is this severity at or above another? */
export function atLeast(severity, floor) {
  return (SEVERITY_RANK[severity] || 0) >= (SEVERITY_RANK[floor] || 0);
}

/** Preserve the verdict codes used by existing JSON consumers. */
export function verdictFor(severity) {
  return atLeast(severity, SERIOUS_FROM) ? "likely-malicious" : "review";
}

/** How many flagged files fall under each verdict. */
export function countVerdicts(records) {
  const counts = { likelyMalicious: 0, review: 0 };
  for (const record of records || []) {
    if (verdictFor(record.severity || topSeverity(record.findings)) === "likely-malicious") counts.likelyMalicious++;
    else counts.review++;
  }
  return counts;
}
