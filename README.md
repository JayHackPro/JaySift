# JaySift

![JaySift, website file scanner by JayHackPro®](docs/assets/hero.png)

JaySift reads the files of a website and points to code that needs a closer look. Each finding gives you the file, the line and the reason. For a WordPress site, it also tells you whether the file sits in a plugin, a theme or WordPress core.

JaySift runs on your own computer. It has no network code, no dependencies and no install script. It never moves, changes or deletes a file.

## Get JaySift 2 (beta)

You need Node.js 22 or later.

```bash
npm install -g https://github.com/JayHackPro/JaySift/releases/download/v2.0.0-beta.1/jaysift-2.0.0-beta.1.tgz
```

You can also [download the file](https://github.com/JayHackPro/JaySift/releases/tag/v2.0.0-beta.1) and compare its SHA-256 checksum with the one on the release page. To run JaySift from source, clone this repository and use `node bin/jaysift.js` in place of `jaysift`.

JaySift 2 isn't on npm yet. The registry still has 1.4.1, an older version.

## Scan a site

Work on a copy of the site, such as a backup or an SFTP download.

```bash
jaysift ./my-site
```

| Command | What it does |
| --- | --- |
| `jaysift ./my-site` | Scans a folder and lists what needs a look |
| `jaysift ./my-site --json` | Writes the report as JSON |
| `jaysift --compare ./trusted ./my-site` | Shows which files differ between two copies |
| `jaysift --selftest` | Checks that detection works |
| `jaysift --help` | Lists every option and limit |

Exit code 0 means a complete scan found nothing. Code 1 means there is something to review. Code 2 means an error or an incomplete scan, so JaySift never reports an unfinished scan as clean.

## What a finding means

A finding is a reason to look at a file. Compare the file with a trusted copy of the same release before you change it. JaySift can miss threats and flag clean files. It can't check a site from its address, read a database or watch for changes between scans.

We keep a [public set of test cases](test/corpus/) with harmless stand-ins for real techniques. The [changelog](CHANGELOG.md) lists what each version caught and missed.

## Earlier versions on npm

GitHub's advisory database lists two older versions, 1.5.0 and 1.2.1, as malware. We read every line of both, rebuilt them from this repository and ran them in a sandbox. We found no malicious code, and we have asked npm to correct the listings. [Check the evidence yourself](SECURITY.md#versions-150-and-121).

[Changelog](CHANGELOG.md) · [Detection rules](src/rules.js) · [Contributing](CONTRIBUTING.md) · [Report a security issue](SECURITY.md#reporting-a-vulnerability)

[JayHackPro®](https://www.jayhackpro.com/) · [Trust Center](https://www.jayhackpro.com/trust) · [MIT license](LICENSE)
