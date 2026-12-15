# JaySift

JaySift scans local copies of website files for suspicious code. It lists the file, line number and rule behind each finding. For a WordPress site, it can also tell you whether the file belongs to a plugin, a theme or WordPress itself.

> [!WARNING]
> Do not install or run [JaySift 1.5.0](https://github.com/advisories/GHSA-pv6m-32xh-4r4w) or [the earlier 1.2.1 package](https://github.com/advisories/GHSA-9r6j-mj8j-37g7). GitHub issued malware advisories for both npm releases. Neither advisory lists a patched version.
>
> If you installed either package, stop using it. From a separate trusted device, revoke and replace any credentials the affected machine could access. See [affected packages and recovery steps](SECURITY.md).

## Reading an existing report

In a JSON report, start with `startedAt` and `summary.scanned`. A scan that read zero files can still show zero findings.

If a report flags a WordPress core file, compare it with the original from the same WordPress release. Moving the entire file into quarantine can take the site offline. For a plugin or theme, check for local changes with whoever maintains it.

| Field in 1.5.0 | What it records |
| --- | --- |
| `flagged` | Files with at least one finding. Older clients can read the same list from `infected`. |
| `flagged[].severity` | The highest severity among the findings for that file. |
| `flagged[].verdict` | `likely-malicious` for high or critical findings, `review` for medium or low. Both need a closer look. |
| `summary.skippedDirNames` | Directory names the scanner excluded. Older reports can omit directories the scanner couldn't open. |
| `summary.skippedLarge`, `summary.unreadable` | Counts of files over the size limit and files the scanner couldn't read. |

A `hash.known_bad` finding always points to line 1. The SHA-256 match covers the entire file. The line number is a placeholder.

JaySift reads files on disk. It can't check a site from its URL, inspect database records, verify plugin versions or monitor changes between scans. If you already quarantined a file, keep the vault and report together for review.

## Test results

With the default settings, 1.5.0 flagged 36 of 45 simulated threats and 3 of 24 clean files. None of the clean files received a high or critical rating. The scanner missed nine cases. We wrote these [test cases](test/corpus/) to catch regressions. They don't measure accuracy on production sites.

[Release history](CHANGELOG.md) · [Detection rules](src/rules.js) · [Contributing](CONTRIBUTING.md) · [Report a security issue](SECURITY.md#reporting-a-vulnerability)

[JayHackPro®](https://www.jayhackpro.com/) · [MIT license](LICENSE)
