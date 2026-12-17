// Pack the project without running any package script. Check that the archive holds
// only the approved files, that they match this folder, and that the command starts.
// CI runs this. It needs npm and tar, so it is not part of the test suite.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Add a file here only after reviewing it. This list is separate from "files"
// in package.json on purpose, so one edit cannot change both.
const APPROVED = [
  "CHANGELOG.md", "DISCLOSURE", "LICENSE", "README.md", "SECURITY.md", "package.json", "bin/jaysift.js",
  ...["banner", "calls", "colors", "compare", "coverage", "flow", "hashes", "heuristics", "index", "php",
    "read-file", "report", "review", "rules", "scanner", "selftest", "serverconfig", "severity", "site", "walk"
  ].map(name => "src/" + name + ".js")
].sort();

const root = fileURLToPath(new URL("../", import.meta.url));
const temp = fs.mkdtempSync(path.join(os.tmpdir(), "sift-pack-"));
const run = (command, args, cwd) => execFileSync(command, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });

try {
  run("npm", ["pack", "--ignore-scripts", "--pack-destination", temp], root);
  const [archive, ...extra] = fs.readdirSync(temp);
  assert.ok(archive?.endsWith(".tgz") && !extra.length, "Expected one archive");
  run("tar", ["-xzf", archive], temp);

  const base = path.join(temp, "package");
  const found = [];
  const list = dir => {
    for (const entry of fs.readdirSync(path.join(base, dir), { withFileTypes: true })) {
      const name = path.posix.join(dir, entry.name);
      if (entry.isDirectory()) list(name);
      else {
        assert.ok(entry.isFile(), name + " is not an ordinary file");
        found.push(name);
      }
    }
  };
  list("");
  assert.deepEqual(found.sort(), APPROVED, "The archive does not match the approved list");

  for (const name of APPROVED) {
    const file = path.join(base, name);
    assert.ok(fs.readFileSync(file).equals(fs.readFileSync(path.join(root, name))), name + " differs from the source");
    assert.equal((fs.statSync(file).mode & 0o111) !== 0, name === "bin/jaysift.js", name + " has the wrong file mode");
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(base, "package.json"), "utf8"));
  assert.deepEqual(Object.keys(pkg.scripts ?? {}), ["test"], "Only the test script is allowed");
  const bin = path.join(base, "bin", "jaysift.js");
  assert.equal(run(process.execPath, [bin, "--version"], temp).trim(), pkg.version);
  assert.equal(JSON.parse(run(process.execPath, [bin, "--selftest", "--json"], temp)).passed, true);
  console.log("The archive holds the " + APPROVED.length + " approved files and nothing else.");
} finally {
  fs.rmSync(temp, { recursive: true, force: true });
}
