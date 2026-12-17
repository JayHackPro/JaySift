/*! JaySift by JayHackPro® | Designed by Jayden Yoon ZK | MIT License */

// Render data as one terminal line. Preserve ordinary Unicode and make control
// characters and directional overrides visible, even when colors are disabled.
export function display(value) {
  return String(value).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, c =>
    "\\u{" + c.codePointAt(0).toString(16) + "}");
}

// JSON already escapes C0 characters inside strings. Preserve filenames and
// evidence on parse while protecting terminals from C1 and bidi controls.
export function terminalSafeJson(value, indent) {
  return JSON.stringify(value, null, indent).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, c => c === "\n" ? c
    : c.split("").map(unit => "\\u" + unit.charCodeAt(0).toString(16).padStart(4, "0")).join(""));
}

export function scanExitCode(result) {
  if (!Number.isSafeInteger(result.stats?.scanned) || result.stats.scanned < 1 ||
      !Array.isArray(result.flagged) || !["limited", "scanned"].includes(result.coverage?.status)) return 2;
  if (result.flagged.length) return 1;
  return result.coverage.status === "scanned" ? 0 : 2;
}

export function actionProblem(flags, targets = []) {
  const actions = ["help", "version", "banner", "selftest", "compare"].filter(k => flags[k]);
  if (actions.length > 1) return "Choose one action at a time.";
  const action = actions[0];
  const allowed = new Set(["no-color", "no-banner"]);
  if (!action || action === "selftest" || action === "compare") allowed.add("json");
  if (action) allowed.add(action);
  else for (const k of ["ignore-rule", "include", "min-severity", "hashes", "max-size", "verbose"]) allowed.add(k);
  for (const [key, value] of Object.entries(flags)) {
    if (["ignore-rule", "include"].includes(key) && Array.isArray(value) && value.length === 0) continue;
    if (!allowed.has(key)) return "This option is unavailable for the selected action.";
  }
  if (action && targets.length !== (action === "compare" ? 1 : 0)) {
    return action === "compare" ? "Choose two separate local folders." : "That action takes no file paths.";
  }
  return null;
}

export function comparisonOutput(result, version, json = false) {
  const { status, unchanged, added, removed, changed, skipped } = result;
  const code = status === "unchanged" ? 0 : status === "different" ? 1 : 2;
  const note = "These are file differences only. Check each change against your release records.";
  if (json) {
    const record = { tool: "JaySift", version, mode: "compare", status, unchanged, skipped,
      changed, added: code === 2 ? null : added, removed: code === 2 ? null : removed, note };
    return { code, output: terminalSafeJson(record) + "\n" };
  }
  const lines = [
    code === 2 ? "Comparison incomplete" : code ? "Files differ" : "Compared files match",
    unchanged + " matched, " + changed.length + " changed",
    code === 2 ? "Could not check everything. Additions and removals are unknown. Issues: " + skipped
      : added.length + " added, " + removed.length + " removed",
  ];
  let remaining = 30;
  let hidden = 0;
  for (const [label, group] of [["Changed", changed], ["Added", added], ["Removed", removed]]) {
    if (code === 2 && label !== "Changed") continue;
    for (const name of group) {
      if (remaining-- > 0) lines.push(label + "  " + display(name));
      else hidden++;
    }
  }
  if (hidden) lines.push(hidden + " more. JSON output includes the full list.");
  lines.push(note);
  return { code, output: lines.join("\n") + "\n" };
}
