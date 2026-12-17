/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */
import { createHash } from "node:crypto";

const EICAR_DIGEST = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const TEST_FILE = Object.freeze({
  name: "EICAR antivirus test file",
  severity: "medium",
  category: "test",
  description: "This is the harmless EICAR antivirus test file. Its presence alone does not indicate an infection."
});
const CUSTOM_NAME = "SHA-256 list match";

// Keep the legacy export and rule ID for existing callers. The only built-in
// digest identifies a test file. User lists supply the other matches.
export const KNOWN_BAD = new Map([[EICAR_DIGEST, TEST_FILE]]);

export function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

export function matchHash(buffer, extra) {
  return matchDigest(sha256(buffer), extra);
}

export function matchDigest(digest, extra) {
  if (!/^[0-9a-f]{64}$/.test(digest)) return null;
  const testFile = digest === EICAR_DIGEST;
  const hit = testFile ? TEST_FILE : extra?.get(digest);
  if (!hit) return null;
  return {
    id: "hash.known_bad",
    name: hit.name || CUSTOM_NAME,
    severity: "medium",
    category: testFile ? "test" : "known",
    line: 1,
    evidence: "sha256:" + digest,
    description: testFile ? TEST_FILE.description :
      "The file matches a SHA-256 digest in your list. Check why the digest was listed and whether you expect this file."
  };
}

/** Read one SHA-256 digest and optional label per line. */
export function parseHashList(text) {
  const map = new Map();
  for (const rawLine of String(text).split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const match = line.match(/^([0-9a-f]{64})(?:\s+(.*))?$/i);
    if (!match) continue;
    map.set(match[1].toLowerCase(), { name: match[2] || CUSTOM_NAME, severity: "medium", category: "known" });
  }
  return map;
}
