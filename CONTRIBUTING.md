# Contributing to JaySift

Thank you for helping. Run `npm test` before you send a change. The tests need Node.js 22 or later, use harmless samples and make no network requests.

## Report a false positive

Include the JaySift version, the rule ID and the type of file it flagged. If a public release of a plugin or theme triggered the finding, link to that release and give the path within it. Explain what the flagged code does.

For example, a useful report might say that a rule flagged a PHP example in a plugin's `readme.txt`. The filename and rule ID help us distinguish a documentation example from a finding in the plugin itself.

Check reports for private paths, credentials and source excerpts before sharing them. Send suspected vulnerabilities and sensitive reports [privately](SECURITY.md#reporting-a-vulnerability).

## Propose a change

Keep the patch focused on one behavior. Explain what happened before the change and what a maintainer should expect afterward. Mention changes to JSON fields or exit codes in the pull request.

- Give each rule a stable ID, file types, a severity level and a reference. Describe what it matches and why you chose that severity.
- For a regression test, use a small, harmless example and a similar file that should pass. Don't attach live malware or a customer's files.
- Keep runtime dependencies, network access and file writes out of the scanner. Follow the existing JavaScript style and preserve the license and author notices.

The [signature rules](src/rules.js) match known patterns. The [heuristics](src/heuristics.js) also consider a file's location and contents. See the [rule tests](test/rules.test.mjs) and [heuristic tests](test/heuristics.test.mjs) for examples.
