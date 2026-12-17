/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */

// Public API for reviewing offline copies of website files.
export { scan, scanBuffer, worstSeverity, SEVERITY_RANK } from "./scanner.js";
export { SEVERITIES, SERIOUS_FROM, topSeverity, verdictFor, countVerdicts } from "./severity.js";
export { readPhp } from "./php.js";
// Building blocks. The includeEvidence option does not apply to these five:
// runPhpFlow, runPhpCalls, runServerConfigChecks, runHeuristics and matchHash.
// Their findings always hold a source excerpt or a file digest. Use scan() or
// scanBuffer() for results that leave both out.
export { runPhpFlow } from "./flow.js";
export { runPhpCalls } from "./calls.js";
export { runServerConfigChecks } from "./serverconfig.js";
export { walk, DEFAULT_SKIP_DIRS, skipDirsWithout } from "./walk.js";
export {
  findWordPressRoots,
  classifySiteFile,
  readWordPressVersion,
  countSiteRoles,
  SITE_ROLES
} from "./site.js";
export { RULES, rulesForKind, kindForPath } from "./rules.js";
export { runHeuristics, shannonEntropy } from "./heuristics.js";
export { KNOWN_BAD, sha256, matchHash, parseHashList } from "./hashes.js";
export { selfTest } from "./selftest.js";
export { formatHuman, toJson, summaryLine, banner } from "./report.js";
export { compareCopies } from "./compare.js";
export { coverageFor } from "./coverage.js";
