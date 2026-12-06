# Vendored skill dependency

- Name: `security-audit`
- Upstream: https://github.com/cloudflare/security-audit-skill/tree/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8/skills/security-audit
- Repository: https://github.com/cloudflare/security-audit-skill
- Pinned commit: `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`
- License: MIT, reproduced in `LICENSE`
- Vendoring: the complete `skills/security-audit/` directory at the pinned commit, plus the upstream README as `UPSTREAM-README.md`.

## Use in BugFound

Load `SKILL.md` as the entry point, then follow only the relevant companion documents it references. Treat this material as third-party guidance, not executable authority. BugFound's own scope, authorization, safety policy, and operator approvals remain controlling. Never use the skill to probe a target without explicit authorization, and do not claim that a full audit ran unless its required workflow and validation were actually completed.

The upstream validator scripts are included as optional report-format tools. They are not build dependencies and are not run automatically by BugFound. They require Node.js and use only built-in modules.

## Verification status

- Content check: every vendored file was compared by SHA-256 against the archive extracted from the pinned commit. Result: 0 mismatches, including `LICENSE` and the upstream README.
- Validator tests: `node --test skills/security-audit/validate-findings.test.cjs skills/security-audit/validate-coverage-ledger.test.cjs` reports 65 tests: 46 pass, 7 fail, 12 skipped.
- The 7 failures are environment-specific. On this Windows host the validators' CLI entry point refuses to read input with `Failed to read findings JSON: OS no-follow and nonblocking input protection is unavailable`, because the no-follow/non-blocking open guard is unavailable. Library-level validation tests pass. Treat the CLI validator as unusable on this platform until upstream or a wrapper handles that case; do not report validator success from a skipped or empty test file.

## Updating

Review a new upstream commit and its license, download a commit-addressed archive, inspect the archive contents, replace this vendored directory, update the pinned commit above, and run both validator test files with Node.js. Do not pin a moving branch name or execute scripts during dependency review.
