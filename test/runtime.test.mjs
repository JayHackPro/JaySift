import test from "node:test";
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import * as api from "../src/index.js";

const read = file => readFile(new URL("../" + file, import.meta.url), "utf8");
const pkg = JSON.parse(await read("package.json"));

test("the review build is private and contains only explicitly listed modules", async () => {
  assert.equal(pkg.private, true);
  assert.equal(pkg.contentPolicy.class, "dual-use");
  assert.ok(pkg.files.includes("DISCLOSURE"));
  assert.deepEqual(pkg.scripts, { test: "node --test test/*.test.mjs" });
  for (const k of ["dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies"]) {
    assert.equal(Object.keys(pkg[k] || {}).length, 0);
  }
  for (const dir of ["bin", "src"]) {
    const names = await readdir(new URL("../" + dir, import.meta.url), { withFileTypes: true });
    assert.ok(names.every(entry => entry.isFile() && entry.name.endsWith(".js")));
    assert.deepEqual(names.map(entry => dir + "/" + entry.name).sort(),
      pkg.files.filter(file => file.startsWith(dir + "/")).sort());
  }
  assert.ok(!Object.keys(api).some(name => /vault|restore|purge|quarantine/i.test(name)));
});

// Change detector for code review. This is not a substitute for a sandbox.
test("runtime imports and filesystem operations stay within the reviewed set", async () => {
  const allowed = ["node:crypto", "node:fs", "node:path", "node:url"];
  for (const file of pkg.files.filter(item => item.endsWith(".js"))) {
    const source = await read(file);
    for (const [, specifier] of source.matchAll(/(?:from|import)\s*["']([^"']+)["']/g)) {
      if (allowed.includes(specifier)) continue;
      const url = new URL(specifier, "file:///" + file);
      assert.ok(specifier.startsWith(".") && pkg.files.includes(url.pathname.slice(1)), file);
    }
    assert.doesNotMatch(source, /\b(?:import|require|fetch|WebSocket|Worker|process\.(?:binding|getBuiltinModule|dlopen))\s*\(/);
    assert.doesNotMatch(source, /\b(?:writeFile|truncate|mkdir|rmdir|rename|unlink|appendFile|createWriteStream|copyFile|chmod|symlink|rm)\s*\(/);
    assert.doesNotMatch(source, /\b(?:O_WRONLY|O_RDWR|O_TRUNC|O_CREAT|O_APPEND)\b/);
    for (const [, method] of source.matchAll(/\bfs\.(\w+)\s*\(/g)) {
      assert.ok(["open", "opendir", "lstat"].includes(method), file + " uses " + method);
    }
    if (source.includes("fs.open(")) assert.ok(source.includes("constants.O_RDONLY"), file);
  }
});
