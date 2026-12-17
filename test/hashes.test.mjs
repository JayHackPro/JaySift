import { test } from "node:test";
import assert from "node:assert/strict";
import { sha256, matchHash, matchDigest, parseHashList, KNOWN_BAD } from "../src/hashes.js";

const ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const TEST_DIGEST = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

test("SHA-256 matches the reference digest for abc", () => {
  assert.equal(sha256(Buffer.from("abc")), ABC);
});

test("a user label cannot override the built-in harmless test file", () => {
  assert.equal(KNOWN_BAD.get(TEST_DIGEST).category, "test");
  const list = parseHashList(TEST_DIGEST + "  override");
  const hit = matchDigest(TEST_DIGEST, list);
  assert.equal(hit.name, "EICAR antivirus test file");
  assert.equal(hit.category, "test");
  assert.equal(hit.severity, "medium");
  assert.match(hit.description, /harmless/i);
  assert.deepEqual(hit, matchDigest(TEST_DIGEST));
});

test("a supplied digest flags the exact bytes for review", () => {
  const list = parseHashList(ABC + "  Example");
  const sample = Buffer.from("abc");
  const hit = matchHash(sample, list);
  assert.equal(hit.id, "hash.known_bad");
  assert.equal(hit.name, "Example");
  assert.equal(hit.evidence, "sha256:" + ABC);
  assert.equal(hit.severity, "medium");
  assert.match(hit.description, /your list/);
  assert.equal(matchHash(sample), null);
  assert.equal(matchHash(Buffer.from("abd"), list), null);
});

test("a custom map cannot promote a match to critical or mark it as a test", () => {
  const extra = new Map([[ABC, { name: "Sample", severity: "critical", category: "test" }]]);
  const hit = matchHash(Buffer.from("abc"), extra);
  assert.equal(hit.name, "Sample");
  assert.equal(hit.severity, "medium");
  assert.equal(hit.category, "known");
});

test("the parser normalizes hex and ignores invalid lines and comments", () => {
  const list = parseHashList(["# header", "invalid", ABC.toUpperCase(), TEST_DIGEST + "  Sample"].join("\r\n"));
  assert.equal(list.size, 2);
  assert.equal(list.get(ABC).name, "SHA-256 list match");
  assert.equal(list.get(ABC).severity, "medium");
  assert.equal(list.get(TEST_DIGEST).name, "Sample");
});
