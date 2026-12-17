/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */
import { parseHashList } from "./hashes.js";
import { scanBuffer } from "./scanner.js";

const ABC_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/** Exercise the same hash lookup used by the scanner, with a one-byte control. */
export function selfTest() {
  const extraHashes = parseHashList(ABC_DIGEST);
  const sample = scanBuffer("sample.txt", Buffer.from("abc"), { extraHashes, includeEvidence: true });
  const control = scanBuffer("sample.txt", Buffer.from("abd"), { extraHashes });
  const checks = [
    {
      name: "The sample matches its SHA-256 digest",
      ok: sample.some(f => f.id === "hash.known_bad" && f.evidence === "sha256:" + ABC_DIGEST)
    },
    {
      name: "Changing one byte clears the match",
      ok: !control.some(f => f.id === "hash.known_bad")
    }
  ];
  return {
    passed: checks.every(check => check.ok),
    checks,
    note: "This checks SHA-256 matching in memory. It does not scan your files or measure malware detection."
  };
}
