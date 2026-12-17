/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */

import { promises as fs } from "node:fs";
import path from "node:path";
import { inspectScanPath, resolveScanPath } from "./read-file.js";

/**
 * Directory names that are noise for a malware scan. They are skipped by
 * default so a scan of a real project stays fast and readable. The scan
 * report says which of them were skipped, and --include puts them back.
 *
 * A plain "cache" folder is NOT on this list on purpose. On a WordPress site
 * wp-content/cache is web-served, often writable, and a common place to plant
 * a shell, so skipping it would turn a real infection into a clean report.
 */
export const DEFAULT_SKIP_DIRS = new Set([
  ".git",
  ".svn",
  ".hg",
  "node_modules",
  "vendor",
  ".jaysift-quarantine",
  ".jayshield-quarantine",
  ".cache"
]);

/** The skip set minus the names the user asked to include. "all" includes everything. */
export function skipDirsWithout(include) {
  const wanted = new Set(include || []);
  if (wanted.has("all")) return new Set();
  return new Set([...DEFAULT_SKIP_DIRS].filter((name) => !wanted.has(name)));
}

// Account for work across the whole scan. Counting only files we can read
// would leave an unbounded queue of directories, links or unusable entries.
export const MAX_SCAN = Object.freeze({
  entries: 50_000, depth: 64, pathBytes: 32 * 1024 ** 2,
  readBytes: 2 * 1024 ** 3, findings: 25_000
});

export class ScanLimit extends RangeError {
  constructor(key) {
    super("The scan reached its " + key + " limit.");
    this.key = key;
  }
}

export function scanScope(limits = {}) {
  if (!limits || typeof limits !== "object" || Array.isArray(limits)) throw new TypeError("Expected scan limits.");
  const max = { ...MAX_SCAN };
  for (const [key, value] of Object.entries(limits)) {
    if (!Object.hasOwn(max, key) || !Number.isSafeInteger(value) || value < 1 || value > MAX_SCAN[key]) {
      throw new RangeError("Choose a positive scan limit within the supported range.");
    }
    max[key] = value;
  }
  const seen = new Set();
  let entries = 0, bytes = 0, duplicates = 0;
  return {
    max: Object.freeze(max),
    get duplicates() { return duplicates; },
    visit(file) {
      if (++entries > max.entries) throw new ScanLimit("entries");
      bytes += Buffer.byteLength(file);
      if (bytes > max.pathBytes) throw new ScanLimit("pathBytes");
    },
    first(file) {
      // Compare paths, not file numbers. Some filesystems reuse a number, and
      // a file skipped for that reason would never be read or reported.
      if (seen.has(file)) {
        duplicates++;
        return false;
      }
      seen.add(file);
      return true;
    }
  };
}

/**
 * Yield regular files from an offline tree. Links are always skipped, including
 * links in the path to an explicit target. No option enables following them.
 * If the walk stops early, onUnfinished receives the folders it did not finish.
 */
export async function* walk(root, options = {}) {
  const { skipDirs = DEFAULT_SKIP_DIRS, enterDir, onSkip, onOmit, onOpenDir, onUnfinished } = options;
  const scope = options.scope ?? scanScope(options.limits);
  let stat;
  try {
    root = resolveScanPath(root);
    scope.visit(root);
    stat = await inspectScanPath(root);
  } catch (err) {
    if (err instanceof ScanLimit) onUnfinished?.([root]);
    if (err instanceof ScanLimit || !onOmit) throw err;
    onOmit("unreadableEntries");
    return;
  }
  // Each explicit target defines its own filesystem boundary.
  const device = stat.dev;
  if (stat.isFile()) {
    if (stat.nlink !== 1) onOmit?.("skippedHardlinks");
    else if (scope.first(root)) {
      let stopped = true;
      try {
        yield { path: root, size: stat.size, device };
        stopped = false;
      } finally {
        if (stopped) onUnfinished?.([root]);
      }
    }
    return;
  }
  if (!stat.isDirectory()) {
    onOmit?.(stat.isSymbolicLink() ? "skippedLinks" : "skippedSpecial");
    return;
  }

  const stack = [{ dir: root, depth: 0 }];
  while (stack.length) {
    const { dir, depth } = stack.pop();
    let handle;
    try {
      const current = await inspectScanPath(dir);
      if (current.isSymbolicLink()) {
        onOmit?.("skippedLinks");
        continue;
      }
      if (current.dev !== device) {
        onOmit?.("skippedFilesystems");
        continue;
      }
      if (!current.isDirectory()) {
        onOmit?.("unreadableDirs");
        continue;
      }
      if (!scope.first(dir)) continue;
      handle = await fs.opendir(dir, { encoding: "buffer" });
    } catch {
      onOmit?.("unreadableDirs");
      continue;
    }

    let stopped = true;
    try {
      onOpenDir?.(dir, root);
      while (true) {
        let entry;
        try {
          entry = await handle.read();
        } catch {
          onOmit?.("unreadableDirs");
          break;
        }
        if (!entry) break;
        const name = entry.name.toString("utf8");
        const full = path.join(dir, name);
        scope.visit(full);
        // Decoding an invalid filename with a replacement character can
        // otherwise make two names point at the same file.
        if (!Buffer.from(name).equals(entry.name) || name.includes("\\")) {
          onOmit?.("unreadableEntries");
          continue;
        }
        if (entry.isSymbolicLink()) {
          onOmit?.("skippedLinks");
        } else if (entry.isDirectory()) {
          if (skipDirs.has(name)) onSkip?.(name, full);
          else if (enterDir && !enterDir(full)) onOmit?.("skippedDirs");
          else {
            if (depth >= scope.max.depth) throw new ScanLimit("depth");
            stack.push({ dir: full, depth: depth + 1 });
          }
        } else if (entry.isFile()) {
          let file;
          try {
            file = await inspectScanPath(full);
          } catch {
            onOmit?.("unreadableEntries");
            continue;
          }
          if (file.isSymbolicLink()) onOmit?.("skippedLinks");
          else if (file.dev !== device) onOmit?.("skippedFilesystems");
          else if (!file.isFile()) onOmit?.("unreadableEntries");
          else if (file.nlink !== 1) onOmit?.("skippedHardlinks");
          else if (scope.first(full)) yield { path: full, size: file.size, device };
        } else {
          onOmit?.("skippedSpecial");
        }
      }
      stopped = false;
    } finally {
      if (stopped) onUnfinished?.([dir, ...stack.map(item => item.dir).reverse()]);
      await handle.close();
    }
  }
}
