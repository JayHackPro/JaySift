/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */
import { createHash } from "node:crypto";
import { constants, promises as fs } from "node:fs";
import path from "node:path";
import { resolveScanPath } from "./read-file.js";

// Per tree, including directories and entries we cannot use.
const ENTRY_LIMIT = 50_000;
const DEPTH_LIMIT = 64;
const PATH_BUDGET = 32 * 1024 ** 2;
const FILE_LIMIT = 64 * 1024 ** 2;
const READ_BUDGET = 2 * 1024 ** 3;
const options = { bigint: true };

function sameEntry(a, b) {
  return a.dev === b.dev && a.ino === b.ino;
}

function stable(a, b) {
  return sameEntry(a, b) && a.mode === b.mode && a.nlink === b.nlink && a.size === b.size &&
    a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}

// Stop before descending through a link. Compare directory identities so that
// different spellings on a case-insensitive volume cannot hide a nested copy.
async function root(dir) {
  const volume = path.parse(dir).root;
  let current = volume;
  const chain = [];
  for (const part of dir.slice(volume.length).split(path.sep)) {
    current = path.join(current, part);
    const stat = await fs.lstat(current, options);
    if (!stat.isDirectory()) throw new Error("Expected a directory");
    chain.push(stat);
  }
  return { dir, info: chain.at(-1), chain };
}

function contains(parent, child) {
  return child.chain.some(info => sameEntry(info, parent.info));
}

async function checkRoot(tree) {
  const current = await root(tree.dir);
  if (!stable(tree.info, current.info) ||
      tree.chain.some((info, i) => !sameEntry(info, current.chain[i]))) {
    throw new Error("Snapshot path changed");
  }
}

async function digest(file, info, buffer) {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  const handle = await fs.open(file, flags);
  try {
    if (!stable(info, await handle.stat(options))) return null;
    const hash = createHash("sha256");
    let remaining = Number(info.size);
    while (remaining > 0) {
      const { bytesRead } = await handle.read(buffer, 0, Math.min(remaining, buffer.length), null);
      if (!bytesRead) return null;
      hash.update(buffer.subarray(0, bytesRead));
      remaining -= bytesRead;
    }
    if (!stable(info, await handle.stat(options)) ||
        !stable(info, await fs.lstat(file, options))) return null;
    return hash.digest("hex");
  } finally {
    await handle.close();
  }
}

async function inventory(tree, other, visited) {
  const files = new Map();
  const checked = [];
  const buffer = Buffer.alloc(64 * 1024);
  let entries = 0;
  let skipped = 0;
  let pathBytes = 0;
  let bytes = 0;

  async function visit(dir, prefix, info, depth) {
    const key = String(info.dev) + "/" + String(info.ino);
    if (visited.has(key) || sameEntry(info, other.info) || depth > DEPTH_LIMIT) {
      skipped++;
      return;
    }
    visited.add(key);
    if (!stable(info, await fs.lstat(dir, options))) throw new Error("Folder changed");
    if (prefix) checked.push([prefix.slice(0, -1), info]);
    const names = [];
    // Bound directory enumeration before sorting. Invalid UTF-8 must never alias
    // a different filename through replacement characters.
    for await (const entry of await fs.opendir(dir, { encoding: "buffer" })) {
      if (++entries > ENTRY_LIMIT) throw new Error("Entry limit exceeded");
      const name = entry.name.toString("utf8");
      if (!Buffer.from(name).equals(entry.name) || name.includes("\\")) {
        skipped++;
        continue;
      }
      pathBytes += Buffer.byteLength(prefix + name);
      if (pathBytes > PATH_BUDGET) throw new Error("Path budget exceeded");
      names.push(name);
    }
    for (const name of names.sort()) {
      const file = path.join(dir, name);
      const relative = prefix + name;
      const child = await fs.lstat(file, options).catch(() => null);
      if (!child || child.dev !== tree.info.dev) {
        skipped++;
      } else if (child.isDirectory()) {
        await visit(file, relative + "/", child, depth + 1);
      } else if (child.isFile() && child.nlink === 1n && child.size <= FILE_LIMIT &&
                 bytes + Number(child.size) <= READ_BUDGET) {
        bytes += Number(child.size);
        const hash = await digest(file, child, buffer).catch(() => null);
        if (hash) {
          files.set(relative, hash);
          checked.push([relative, child]);
        } else skipped++;
      } else {
        // Links, devices, sockets and over-budget files are never opened.
        skipped++;
      }
    }
    if (!stable(info, await fs.lstat(dir, options))) throw new Error("Folder changed");
  }

  await checkRoot(tree);
  await visit(tree.dir, "", tree.info, 0);
  // A file in the first copy may change while we read the second. Recheck
  // parents before children and discard the comparison on any observed drift.
  async function verify() {
    await checkRoot(tree);
    for (const [relative, info] of checked) {
      const current = await fs.lstat(path.join(tree.dir, relative), options);
      if (!stable(info, current)) throw new Error("Snapshot changed");
    }
  }
  return { files, skipped: skipped || (files.size === 0 ? 1 : 0), verify };
}

/**
 * Compare two static, isolated directory copies, one from a trusted identical
 * build. Use offline snapshots without links or '..' in their paths, never
 * a changing or attacker-controlled mount. Metadata checks are not atomic.
 * Compares regular file contents only, including hidden files. Permissions,
 * empty folders and ownership are outside this check. A match says nothing
 * about the safety of the reference itself. Treat every returned path as
 * untrusted text. Skipped counts coverage issues, not necessarily files.
 */
export async function compareCopies(referenceDir, siteDir) {
  const result = { status: "incomplete", unchanged: 0, added: [], removed: [], changed: [], skipped: 0 };
  let before, after;
  try {
    // Validate both inputs before any filesystem traversal.
    const paths = [referenceDir, siteDir].map(resolveScanPath);
    const reference = await root(paths[0]);
    const site = await root(paths[1]);
    if (contains(reference, site) || contains(site, reference)) {
      return { ...result, skipped: 1 };
    }
    const visited = new Set();
    before = await inventory(reference, site, visited);
    after = await inventory(site, reference, visited);
    await before.verify();
    await after.verify();
  } catch {
    // Do not expose absolute paths or describe inaccessible subtrees as deleted.
    return { ...result, skipped: 1 };
  }

  result.skipped = before.skipped + after.skipped;
  for (const [name, hash] of before.files) {
    if (!after.files.has(name)) {
      if (!result.skipped) result.removed.push(name);
    } else if (after.files.get(name) === hash) result.unchanged++;
    else result.changed.push(name);
  }
  if (!result.skipped) {
    for (const name of after.files.keys()) {
      if (!before.files.has(name)) result.added.push(name);
    }
    result.status = result.added.length || result.removed.length || result.changed.length
      ? "different" : "unchanged";
  }
  for (const paths of [result.added, result.removed, result.changed]) paths.sort();
  return result;
}
