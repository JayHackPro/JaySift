# JaySift security

## Reporting a vulnerability

Email [info@jayhackpro.com](mailto:info@jayhackpro.com?subject=JaySift%20security) with the subject `JaySift security`. Tell us the version, your operating system and what happened.

Please report a file that crashes the scanner, any read outside the folder you chose, and any write to disk. If a missed or mistaken finding put a site at risk, describe the effect. For an ordinary detection error, see [how to report a false positive](CONTRIBUTING.md#report-a-false-positive).

We'll acknowledge your report and ask how you'd like to be credited if we publish a fix. Leave out passwords, keys, private source code, customer data and live malware.

## How JaySift 2 is built

- It only reads. There is no command that moves, changes or deletes a file.
- It has no network code, no install script and no runtime dependencies, and it starts no other programs. Tests check [the code](test/runtime.test.mjs) and [the package](test/check-package.mjs) for this.
- An empty or unfinished scan exits with code 2, so it can't pass as a clean result.
- Links are skipped, and a scan stays on the disk that holds the folder you chose.
- Reports leave out source code unless you ask for it.
- Each change is tested on Linux, macOS and Windows with Node.js 22, 24 and 26.

## Versions 1.5.0 and 1.2.1

GitHub's advisory database lists `jaysift@1.5.0` ([GHSA-pv6m-32xh-4r4w](https://github.com/advisories/GHSA-pv6m-32xh-4r4w)) and `@jayhackpro/jayshield@1.2.1` ([GHSA-9r6j-mj8j-37g7](https://github.com/advisories/GHSA-9r6j-mj8j-37g7)) as malware. The advisories don't say what triggered them. **We examined both versions and found no malicious code.**

On 18 December 2026 we finished these checks:

| Check | 1.5.0 | 1.2.1 |
| --- | --- | --- |
| Package rebuilt from the public commit is identical to the one npm published | Yes | Yes |
| Network code | None | None |
| Code that starts other programs | None | None |
| Install scripts or dependencies | None | None |
| Hidden or encoded program code | None | None |
| Connection attempts when run in a sandbox | 0 | 0 |
| Programs started when run in a sandbox | 0 | 0 |

In the sandbox we loaded each version and ran its scan, self-test, quarantine and restore. Files were written only in the self-test's temporary folder, in the quarantine folder and, on restore, back where they came from. The recorder we used caught a deliberate connection and a deliberate program start, so it would have seen a real one.

These are our own checks. We have asked npm to have a different analyst examine both versions. Both advisories are still in place.

### Why a scanner can look like malware

To find harmful code, JaySift has to carry descriptions of it. These versions also had an optional self-test. It wrote the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/), which is harmless and made for testing antivirus tools, next to a short sample that resembles a webshell and does nothing. Then it deleted both. Another scanner can mistake either for the real thing. We think that is the likeliest cause.

npm asks security tools to [declare that their contents can look like malware](https://docs.npmjs.com/policies/dual-use/), so they can be told apart from the real thing. Version 1.5.0 didn't have that declaration. JaySift 2 has it.

### The version before 1.2.1

The program code in 1.2.1 is the same as in 1.2.0, apart from the ® after the name and the version number. Both were published on 13 July 2026. As of 18 December 2026, npm still offers 1.2.0 and the advisory database doesn't list it. You can [compare the two versions](https://github.com/JayHackPro/JaySift/compare/v1.2.0...v1.2.1) or run:

```bash
git diff v1.2.0 v1.2.1 -- src bin
```

### Check it yourself

You can rebuild the published package from this repository without running it:

```bash
git clone https://github.com/JayHackPro/JaySift.git
cd JaySift
git checkout a5226e40196b80b72ad967ad5a036ec4ab49ee8e
npm pack --ignore-scripts
shasum -a 256 jaysift-1.5.0.tgz
```

The unpacked files match with any recent npm. To get the same compressed file, use the versions below.

| Version | Commit | Built with | SHA-256 |
| --- | --- | --- | --- |
| 1.5.0 | [`a5226e4`](https://github.com/JayHackPro/JaySift/commit/a5226e40196b80b72ad967ad5a036ec4ab49ee8e) | Node.js 24.22.1, npm 11.19.1 | `debde77fb9654a8b49a743d9abd8968bc8e76b9cda83a9be04df28828ad5f39e` |
| 1.2.1 | [`890438f`](https://github.com/JayHackPro/JaySift/commit/890438f972c683cac285193d3bffab8fbd383a66) | Node.js 26.12.1, npm 11.20.0 | `22ce9e1bb07133bf9bb458ffc3b21c608192378cccb0c65bc6d6bd72728324a1` |

The [release records](docs/release-evidence.json) hold npm's own signatures for both packages. If you find something we missed, [tell us](#reporting-a-vulnerability).

### If you installed either release

Our checks found nothing in these versions that puts your computer or passwords at risk. GitHub's advisories still carry its standard malware advice: treat the computer as compromised, remove the package, and replace passwords and keys from a different device. Follow that advice if you want to rule out any doubt or if your workplace requires it.

Neither version is on npm any more. For new scans, use [JaySift 2](README.md#get-jaysift-2-beta).
