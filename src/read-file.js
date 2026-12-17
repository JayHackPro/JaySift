/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */
import { constants, promises as fs, readlinkSync } from "node:fs";
import path from "node:path";

export function checkReadLimit(maxBytes) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 64 * 1024 ** 2) {
    throw new RangeError("Choose a size limit between one byte and 64 MiB.");
  }
}

// Reject ambiguous paths before normalization can erase a component such as
// the link in link/../file. Bind relative paths to the caller's current directory.
export function resolveScanPath(file) {
  if (typeof file !== "string" || !file.trim() || file.includes("\0") ||
      /^[a-z][a-z\d+.-]*:\/\//i.test(file) || /^[\\/]{2}/.test(file) ||
      /^[a-z]:(?![\\/])/i.test(file) || file.split(/[\\/]/).includes("..") ||
      (path.sep === "/" && file.includes("\\")) ||
      Buffer.from(file).toString() !== file) {
    throw new TypeError("Choose a local file or folder without parent path segments.");
  }
  const absolute = path.resolve(file);
  if (absolute === path.parse(absolute).root) {
    throw new TypeError("Choose a folder below the volume root.");
  }
  // On macOS the system temporary directory is often printed with /var or
  // /tmp. Only accept those exact aliases, then use the physical path.
  if (process.platform === "darwin") {
    const alias = /^\/(?:tmp|var)(?=\/|$)/.exec(absolute)?.[0];
    if (alias) {
      let destination;
      try {
        destination = readlinkSync(alias);
      } catch (error) {
        if (error.code !== "EINVAL") throw error;
      }
      if (destination === "private" + alias || destination === "/private" + alias) {
        return "/private" + absolute;
      }
    }
  }
  return absolute;
}

// lstat alone follows links in parent directories. Stop on the first link
// without probing a child through it. Use a stable, offline copy throughout.
export async function inspectScanPath(file) {
  const absolute = resolveScanPath(file);
  const root = path.parse(absolute).root;
  let current = root;
  let stat;
  for (const name of absolute.slice(root.length).split(path.sep)) {
    current = path.join(current, name);
    stat = await fs.lstat(current);
    if (stat.isSymbolicLink()) return stat;
  }
  return stat;
}

function unchanged(a, b) {
  return a.dev === b.dev && a.ino === b.ino && a.nlink === b.nlink && a.size === b.size &&
    a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
}

export async function readScanFile(file, maxBytes, expectedSize, expectedDevice) {
  checkReadLimit(maxBytes);
  const absolute = resolveScanPath(file);
  const original = await inspectScanPath(absolute);
  if (original.isSymbolicLink()) return { skipped: "skippedLinks" };
  if (expectedDevice !== undefined && original.dev !== expectedDevice) return { skipped: "skippedFilesystems" };
  if (!original.isFile()) return { skipped: "skippedSpecial" };
  // Another name for this file could be outside the selected tree.
  if (original.nlink !== 1) return { skipped: "skippedHardlinks" };
  // The scan budget was charged for the size observed during traversal.
  // Legacy callers may still pass a boolean as the third argument.
  if (typeof expectedSize === "number" && original.size !== expectedSize) return { skipped: "unreadable" };
  if (original.size > maxBytes) return { skipped: "skippedLarge" };

  const flags = constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0);
  const handle = await fs.open(absolute, flags);
  try {
    const before = await handle.stat();
    if (!before.isFile() || !unchanged(original, before)) return { skipped: "unreadable" };
    const buffer = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
      if (!bytesRead) return { skipped: "unreadable" };
      offset += bytesRead;
    }

    const after = await inspectScanPath(absolute);
    if (!after.isFile() || !unchanged(before, after) || !unchanged(before, await handle.stat())) {
      return { skipped: "unreadable" };
    }
    return { buffer };
  } finally {
    await handle.close();
  }
}
