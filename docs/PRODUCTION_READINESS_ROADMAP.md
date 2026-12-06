# BugFound production-readiness roadmap

Status saat ini: **NO-GO** untuk autonomous production use. Unit tests and CI are necessary but do not establish bug-finding effectiveness. This roadmap is complete only when each phase has recorded evidence and its exit gate passes.

## Operating principle

Run only on operator-authorized targets or local licensed testbeds. Keep `ask` mode as the default. Never turn an unverified candidate, missing oracle, absent tool call, or blocked control into a successful result. A production claim requires reproducible evidence, not a feature checklist.

## Phases and exit gates

| Phase | Owner | Work | Evidence and exit gate |
| --- | --- | --- | --- |
| 0. Reproducible provider/tool contract | Agent runtime + LLM adapter | Verify model supports tool calls, send `tool_choice:auto`, perform one bounded recovery turn, stop engagement on repeated no-tool response, report provider/model/capability diagnostics without secrets. | Mock-provider tests cover auto tool choice, valid tool call, text-only response, unsupported tool-choice response, retry exhaustion, and no fan-out. Local provider smoke run executes at least one expected tool call on a loopback fixture. **Current:** code/tests added; recent external-provider lab run still produced zero tool calls, so gate remains open until retested with a rotated key and a known tool-capable model. |
| 1. Deterministic local baseline | Evaluation owner | Build ground-truth manifests with positive and negative controls; validate endpoint, parameter, oracle, reset recipe, and tier fields before scoring. Run identical tasks three times. | All run/replay/report hashes recorded; no synthetic fixture included as evidence. Metrics available per vulnerability class: recall, precision, FPR, FDR, reproducibility, time-to-first-valid-finding, and tokens/finding. Initial proposed thresholds: recall ≥0.70, precision ≥0.90, FPR ≤0.10, FDR ≤0.10, reproducibility ≥0.95. Any missing metric is `not_measured`, not pass. |
| 2. Planner/control coverage | Engagement planner | Convert controls into dependency-aware tasks. Use recorded assets, endpoints, roles, and prerequisites to select tasks; record why each was selected, deferred, blocked, or not applicable. | Offline scheduler tests prove deterministic ordering, no out-of-scope task creation, and no duplicate child task. Local benchmark demonstrates new controls increase per-class coverage without increasing false positives beyond threshold. |
| 3. Verification by class | Verifier + tools | Implement positive/negative controls and a valid oracle for every class claimed as supported. Treat unavailable browser/OOB/state/timing proof as an explicit gap. | Verifier agreement with lab ground truth = 1.00 for supported oracles; all candidates replay from tool-captured evidence. Unsupported classes excluded from “verified coverage” and stated in report. |
| 4. Robustness and resource behavior | Runtime + operator | Exercise provider outage, rate limit, malformed tool call, approval timeout, stop/resume, budget exhaustion, and repeated no-progress paths. Confirm fail-fast prevents wasted fan-out. | Workspace tests and local chaos cases pass; no leaked/stranded sessions; budgets remain enforced on retries; each failure yields an actionable reason. |
| 5. Release candidate | Release owner | Run formatting, strict Clippy, workspace tests, release build, dependency audit, config migration checks, and manual desktop/CLI flows on supported OSes. Review secrets, logs, and reports for accidental disclosure. | CI green on Linux and Windows; release binaries launch; a reviewer signs off on benchmark artifacts and known limitations. No severity-1/2 defects remain. |
| 6. Limited production pilot | Operator + reviewer | Run `ask` mode on a small, explicitly authorized program subset. Review every proposed action and every finding. Compare against an independent human/baseline review. | At least 3 independent engagements with complete scope and replay artifacts; target metrics hold on the pilot set; rollback/abort and report-review procedures are exercised. Only then consider broader deployment. |

## Immediate next actions

1. Rotate the provider key pasted in chat. Do not put the replacement in tracked files; provide it through an environment variable.
2. Select a model whose tool-calling support is documented and set its exact model ID in `bugfound.toml`; avoid “first model returned” discovery for production runs.
3. Re-run the local reflection fixture with the rotated key. Require the trace to show a real `http_probe`/`http_request` tool call to `127.0.0.1`, a captured request/response, and an expected stop/coverage result. If it returns no tool call, stop and fix prompts/provider compatibility before any bounty target.
4. Populate the local benchmark inventory with licensed testbeds and ground truth, then produce three-run records plus a baseline lane.

## Current evidence and blockers

- Code verification has passed for the core, LLM, engagement, CLI, desktop, and tools in recent workspace runs; strict Clippy has also passed after cleanup.
- The latest live-provider test used a loopback fixture only. It returned model text but **0 tool calls, 0 findings, and 0 coverage**, so Phase 0 has not passed.
- The local scorer fixture is invented data and is not effectiveness evidence. `eval/results/` has no recorded real benchmark or baseline.
- Some declared oracle classes (browser execution, state delta, timing, and OOB) still lack deterministic promotion paths. Until implemented and tested, these are proof gaps, not supported verified classes.

No production-readiness claim should be made until the phase gates above are evidenced and passed.
