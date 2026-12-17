# JaySift security advisories

Last checked 17 December 2026 (UTC+8)

GitHub’s advisories identify the two npm packages below. **Do not install or run either version.** Neither advisory lists a patched release.

| Affected package | Advisory |
| --- | --- |
| `jaysift@1.5.0` | [GHSA-pv6m-32xh-4r4w](https://github.com/advisories/GHSA-pv6m-32xh-4r4w) |
| `@jayhackpro/jayshield@1.2.1` | [GHSA-9r6j-mj8j-37g7](https://github.com/advisories/GHSA-9r6j-mj8j-37g7) |

We published 1.2.1 under the old npm name. Check both names in your installation records and build logs. A lockfile entry alone doesn't establish that the scanner ran. Visiting jayhackpro.com doesn't install either package.

## If you installed either release

1. Stop using the package. GitHub advises treating the affected machine as compromised. Contact your security team if you installed it on a work device or build server.
2. From a different, trusted device, revoke and replace exposed keys and tokens, including deployment and publishing credentials. Change any passwords the affected machine could access.
3. Remove the package and have the machine assessed. Uninstalling it alone can't rule out further access.

We removed `jaysift-1.5.0.tgz` from the GitHub release. It matched the affected npm archive. Don't run a saved copy. GitHub still provides source archives for the tags.

## Review status

GitHub Support referred our 1.5.0 appeal to npm Trust & Safety on 7 December 2026. On 16 December we submitted the archive comparisons and asked whether the review also covers 1.2.1.

On 17 December we [challenged both classifications](https://www.jayhackpro.com/trust#evidence). We asked npm to assign a different analyst to review each release, identify the behavior behind each finding and correct any unsupported classification. Both advisories remain in effect. We haven't verified 1.4.1 as a safe alternative.

## Archive checks

We verified the npm registry signatures and checked each retained archive against the signed integrity value. We then compared the packaged files with the corresponding Git commit.

| Version | Source | Files matching the source |
| --- | --- | --- |
| 1.5.0 | [`a5226e4`](https://github.com/JayHackPro/JaySift/commit/a5226e40196b80b72ad967ad5a036ec4ab49ee8e) | 21 of 21 |
| 1.2.1 | [`890438f`](https://github.com/JayHackPro/JaySift/commit/890438f972c683cac285193d3bffab8fbd383a66) | 16 of 16 |

The [archive checksums and registry signatures](docs/release-evidence.json) identify what shipped. Neither package declares an install script or runtime dependencies. We found no code that sends scanned files over the network. Both releases include an optional diagnostic that writes test files. The advisories don’t say what triggered the flags. We reviewed the source without running either package. File matches alone cannot establish that a package is safe.

## Reading an earlier scan

Both versions could report zero findings after reading zero files. Check the number of files scanned before relying on a report. Reports may contain source excerpts. Keep them private.

The restore command could overwrite a newer file at the same path. Keep any existing vault and its manifest together. Compare a separate copy with your backups before recovering files.

## Reporting a vulnerability

Email [info@jayhackpro.com](mailto:info@jayhackpro.com?subject=JaySift%20security) with the subject `JaySift security`. Include the package version, operating system, when the problem occurred and what you observed. Use the records you already have. Please don't rerun the scanner to collect more information.

Please report crashes caused by a file, access outside the scan directory, and unexpected writes during quarantine or restore. If a false positive or missed finding put a site at risk, include the impact in your private report. For an ordinary detection error, see [how to report a false positive](CONTRIBUTING.md#report-a-false-positive).

We’ll acknowledge your report and ask how you’d like to be credited if we publish a fix.

Keep sensitive details out of public issues. Don't send credentials, private source code, customer data or live malware.
