# Changelog

See [SECURITY.md](SECURITY.md) for the advisories affecting 1.5.0 and 1.2.1.

## Unreleased

- Added two high-severity PHP checks for calls and callbacks that pass request data to functions selected by name. The rule IDs are `php.call_by_name` and `php.callback_by_name`.
- The PHP parser tracks assignments within their function scope and accounts for variables shared through `use` and `global`.
- On the original test set, the default scan flagged 9 of 16 variants, up from 7 in 1.5.0. Results for the other 53 files were unchanged. In a separate set of 22 new cases, the scanner flagged 13 of 17 simulated threats and none of the five clean files.

## 1.5.0 (2026-11-17)

> [!WARNING]
> Do not install or run `jaysift@1.5.0`. See [GHSA-pv6m-32xh-4r4w](https://github.com/advisories/GHSA-pv6m-32xh-4r4w).

### Reports and quarantine

- Quarantine now moves only files with high or critical findings by default. The report lists files left in place. The CLI accepts `--quarantine-severity` and `quarantineFiles()` accepts `minSeverity` and returns `skipped`.
- Each file in `flagged` has a `severity` and a `verdict`. The API and JSON output retain `infected` as an alias. JSON reports include `summary.flagged`, `summary.likelyMalicious` and `summary.review`. Exit code 1 indicates a finding.
- Files in new vaults end in `.quarantined`. Restore still recognizes older vaults. The report prints the vault path and warns if it's inside the scanned directory.
- Fixed a bug that prevented a second quarantine at the same path after a file reappeared.

### Scanner

- Extended PHP checks to cover indirect calls, includes and command execution. The scanner also reads `.inc` files, `.htaccess`, `.user.ini` and `php.ini`.
- Fixed false positives in plugin directories named `Media`, code samples in `readme.txt`, PHP comments and placeholder `index.php` files.
- Added a [regression test set](test/corpus/) with 45 simulated threats and 24 clean files.

| Default settings | 1.4.1 | 1.5.0 |
| --- | ---: | ---: |
| Simulated threats flagged | 29 of 45 | 36 of 45 |
| Clean files flagged | 7 of 24 | 3 of 24 |
| Clean files rated high or critical | 4 of 24 | 0 of 24 |

The default scan missed nine simulated threats. Two of those files fell outside the scan limits. See the [original test report](https://github.com/JayHackPro/JaySift/blob/a5226e40196b80b72ad967ad5a036ec4ab49ee8e/CHANGELOG.md#still-missed) for details.

## 1.4.1 (2026-11-17)

Updated the package version and sample reports. The scanner is unchanged from 1.4.0.

## 1.4.0 (2026-11-17)

The npm package and CLI were renamed to `jaysift`. The repository moved to [JayHackPro/JaySift](https://github.com/JayHackPro/JaySift).

New vaults use `.jaysift-quarantine`. Existing vaults still work under their original names.

## 1.3.1 (2026-09-14)

- Reports show the WordPress version when available. Findings identify configuration files, core files, themes and plugins, including when the scan starts in `wp-content`.
- The scanner now includes `cache` directories by default. Reports list directory names excluded from the scan. The CLI accepts `--include` and the API accepts `includeDirs`.
- The API returns `sites`, `skippedDirNames` and `stats.skippedDirs`. Individual file records can include `site`.
- Fixed false positives in WordPress core files, cached pages, bundled libraries and Google Tag Manager snippets.
- Fixed a stall when parsing incomplete HTML tags. The CLI now explains why it needs a local path when given a URL.

## 1.3.0 (unpublished)

npm reserved 1.3.0 during an interrupted publish. We released the same code as 1.3.1.

## 1.2.1 (2026-07-13)

> [!WARNING]
> Do not install or run `@jayhackpro/jayshield@1.2.1`. See [GHSA-9r6j-mj8j-37g7](https://github.com/advisories/GHSA-9r6j-mj8j-37g7).

The CLI now prints ® in the startup banner and report header. Detection rules and the JSON format are unchanged from 1.2.0.

## 1.2.0 (2026-07-13)

The startup banner adapts to the terminal width. `--banner` prints it on its own. `--no-banner` and `--json` suppress it.

## 1.1.0 (2026-07-13)

- Added checks for scripts embedded in images and PHP functions selected through request data.
- Reduced false positives in source comments. Removed a rule that flagged ordinary backticks in Markdown.
- Upload handlers now get a low-severity finding because ordinary upload forms can trigger the rule.
- Added CI tests on Node.js 18, 20 and 22.

## 1.0.0 (2026-07-13)

First public release. The CLI scans local website files and reports findings as text or JSON. It supports custom file hashes, severity filters, quarantine and restore.
