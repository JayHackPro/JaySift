/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */

import { inspectScanPath, readScanFile, resolveScanPath } from "./read-file.js";
import path from "node:path";

/**
 * Site awareness.
 *
 * JaySift scans files on disk. On a WordPress site some of those files are
 * the site's own code, and the site cannot run without them. When one of them
 * is flagged, the honest advice is different: quarantining wp-config.php or a
 * theme's functions.php takes the site offline, and injected code inside a
 * real file means the whole file is untrusted and should be replaced with a
 * clean copy. This module tells the report which flagged files are which.
 */

// A WordPress root holds these two side by side.
const WP_MARKER_FILE = "wp-settings.php";
const WP_MARKER_DIR = "wp-includes";
const VERSION_LIMIT = 64 * 1024;

/** Role labels, in the order the report should mention them. */
export const SITE_ROLES = ["config", "core", "theme", "plugin"];

const ADVICE = {
  config:
    "Changing this WordPress configuration file can take your site offline. Check differences against a trusted copy before editing. If secrets were exposed, replace the database password and salts.",
  core:
    "This file sits where WordPress keeps core files. Its location cannot show who put it there. Quarantining it takes the site offline. Replace it with a clean copy of the same version from wordpress.org, or reinstall core.",
  theme:
    "This is a theme file. Quarantining it breaks the theme and can blank the site. Reinstall the theme from where you got it, or switch to a default theme first.",
  plugin:
    "This is a plugin file. Quarantining it makes WordPress deactivate the plugin. Delete the plugin and reinstall a clean copy from wordpress.org or the vendor."
};

// Root files the site cannot serve without.
const ROOT_CONFIG = new Set(["wp-config.php", ".htaccess", "web.config", ".user.ini", "php.ini"]);
const ROOT_CORE = new Set([
  "index.php", "wp-load.php", "wp-settings.php", "wp-blog-header.php", "wp-cron.php",
  "wp-login.php", "xmlrpc.php", "wp-mail.php", "wp-links-opml.php", "wp-signup.php",
  "wp-activate.php", "wp-comments-post.php", "wp-trackback.php", "wp-config-sample.php"
]);

function toPosix(p) {
  return p.replace(/\\/g, "/");
}

function versionFrom(buffer) {
  if (!buffer || buffer.length > VERSION_LIMIT) return null;
  const match = /\$wp_version\s*=\s*['"](\d+(?:\.\d+){1,3}(?:-[a-zA-Z0-9.-]{1,48})?)['"]/.exec(buffer.toString("utf8"));
  return match?.[1] ?? null;
}

/** Inspect only explicitly supplied directories. A file grants no access to siblings. */
export async function findWordPressRoots(targets) {
  if (!Array.isArray(targets)) return [];
  const roots = new Set();
  for (const target of targets) {
    try {
      const dir = resolveScanPath(target);
      if (!(await inspectScanPath(dir)).isDirectory()) continue;
      const marker = await inspectScanPath(path.join(dir, WP_MARKER_FILE));
      if (!marker.isFile()) continue;
      const includes = await inspectScanPath(path.join(dir, WP_MARKER_DIR));
      if (includes.isDirectory()) roots.add(dir);
    } catch {
      // Missing or inaccessible markers cannot establish a site.
    }
  }
  return [...roots];
}

/** Standalone helper. During scans we reuse bytes already read within the scan limit. */
export async function readWordPressVersion(root) {
  try {
    const dir = resolveScanPath(root);
    const { dev } = await inspectScanPath(dir);
    const file = path.join(dir, WP_MARKER_DIR, "version.php");
    return versionFrom((await readScanFile(file, VERSION_LIMIT, undefined, dev)).buffer);
  } catch {
    return null;
  }
}

/** Infer sites from entries actually visited. Never look above a scan target. */
export function wordpressIndex() {
  const markers = new Set();
  const includes = new Set();
  const versions = new Map();
  return {
    onOpenDir(dir, target) {
      if (dir !== target && path.basename(dir) === WP_MARKER_DIR) includes.add(path.dirname(dir));
    },
    onFile(file, buffer, target) {
      if (file === target) return;
      const name = path.basename(file);
      if (name === WP_MARKER_FILE) markers.add(path.dirname(file));
      if (name === "version.php" && path.basename(path.dirname(file)) === WP_MARKER_DIR) {
        versions.set(path.dirname(path.dirname(file)), versionFrom(buffer));
      }
    },
    sites() {
      return [...markers].filter(root => includes.has(root)).sort()
        .map(root => ({ type: "wordpress", root, version: versions.get(root) ?? null }));
    }
  };
}

/**
 * Which part of a WordPress site a file belongs to, or null for files the
 * site does not need (uploads, cache, stray scripts, anything outside a
 * known install). Only files under a detected root are classified, so a
 * random index.php elsewhere is never called core.
 *
 * @param {string} filePath
 * @param {Iterable<string>} roots  absolute WordPress roots
 * @returns {{type:"wordpress", root:string, role:string, advice:string}|null}
 */
export function classifySiteFile(filePath, roots) {
  const abs = path.resolve(filePath);
  for (const root of roots) {
    const rel = path.relative(root, abs);
    if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) continue;
    const posix = toPosix(rel);
    const role = roleFor(posix);
    if (!role) return null;
    return { type: "wordpress", root, role, advice: ADVICE[role] };
  }
  return null;
}

function roleFor(rel) {
  const parts = rel.split("/");
  const name = parts[parts.length - 1];
  if (parts.length === 1) {
    if (ROOT_CONFIG.has(name)) return "config";
    if (ROOT_CORE.has(name)) return "core";
    return null;
  }
  const top = parts[0];
  if (top === "wp-admin" || top === "wp-includes") return "core";
  if (top === "wp-content" && parts.length >= 3) {
    // wp-content/themes/<theme>/... and wp-content/plugins/<plugin>/...
    // Only code counts; a stray image inside a theme is not site code.
    if (!/\.(?:php\d?|phtml|pht|inc)$/i.test(name)) return null;
    if (parts[1] === "themes" && parts.length >= 4) return "theme";
    if (parts[1] === "plugins" && parts.length >= 4) return "plugin";
  }
  return null;
}

/** Count flagged records by site role, for the report. */
export function countSiteRoles(records) {
  const counts = {};
  for (const r of records) {
    if (!r.site) continue;
    counts[r.site.role] = (counts[r.site.role] || 0) + 1;
  }
  return counts;
}
