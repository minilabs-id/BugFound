# BugFound V3 — Status & Handoff (2026-11-27; GA 2026-11-29)

> One-page, honest status of the V3 work. Source of truth is `crates/` and
> `eval/`; design intent is in `docs/architecture/01`–`06`. BugFound reached GA
> for **supervised internal use on authorised targets** on 2026-11-29. This does
> not claim V3 feature completeness or unattended/public-target effectiveness;
> the accepted exceptions are recorded in §6a.

> **Update 2026-12-11 (desktop-only line, ADR-010):** `bugfound-app` + Tauri is
> the only entry point; the CLI, egui shell and Python lab drivers were removed.
> The audit `docs/AUDIT_ARSITEKTUR_HARNESS_OTONOMI_2026-12-11.md` closed F1-F7:
> Ask-mode engagements fail fast with a UI switch to Full auto, fresh configs
> carry bounded budgets (with a Policy warning when Full auto has an unlimited
> field), Full auto opts into narrow target-change approval while keeping the
> per-call scope gate, startup reconciles stale sessions/engagements, role step
> caps survive a zero base, and the verifier now has a deterministic
> `state_delta` path (`state_delta_probe`). A deterministic mock-provider
> fixture is scored in `eval/results/multitenant-lab/`. Current gate:
> `scripts/prod-gate.cmd`. Sections below remain as the historical 2026-11-27/
> 29 record; where they name removed CLI/Python drivers, they are superseded.

## 1. What V3 is

**Agent-Driven Hybrid Bug Bounty Agent.** The agent chooses the next
investigation step; the domain engine supplies versioned technique knowledge;
tools provide capability; persistent investigation state provides continuity;
a deterministic security harness owns authorization; the evidence verifier
decides what is actually proven.

Non-negotiables — **design intent, not a claim that they were originally
enforced**: scope/ROE fail-closed, deny precedence, durable budgets and
approvals, tool-captured bytes + canary as the only proof, local report only
(no submission), ADR-001 kernel/domain separation. Enforcement gaps were closed
by the 2026-11-27 audit / 2026-11-28 repair work; items still deferred are
listed in §6.

## 2. Implementation status

| Phase | Delivered | Honest caveat |
| --- | --- | --- |
| P0 | `investigation_state` + hash-linked `investigation_events`, optimistic revisions, backfill | — |
| P1 | `roe_hash` bound to typed policy, `IntentGate` fail-closed preflight, idempotency keys, host-risk preservation, schema `Warn` default, `busy_timeout`, ROE-aware CLI paths | approval identity threading, `brief_version` ack, redaction consolidation still open |
| P2 | `Planner` seam + `NextStep`/`Plan`, `select_round_tasks`, coverage/repetition ranking, `prioritize_targets` wired | deterministic reference planner initially |
| P3 | Versioned 9-technique catalog with preconditions/safe bounds/pinned mappings, deferred `search`/`get`, catalog-aware ranking | LLM planner landed as a later increment, not in P3 itself |
| P4 | Verifier state machine, CVSS-style confidence, `OobOracle` trait + `HttpOobOracle` (loopback admin API), verifier-owned finding provenance, authoritative report hash | `state_delta` is deterministic via `state_delta_probe` (before/action/after captures); `timing`/`browser_deferred` stay inconclusive; OOB correlation uses a harness-minted per-finding token |
| P5 | Immutable version-checked checkpoints, bounded context projection, observation digests, cost gate | M9 interrupted-run consistency unmeasured by a lab |
| P6 | 16 Tauri IPC commands: read projections + `runtime_chat`, `runtime_chat_send`, `runtime_steer`, `runtime_stop`, `runtime_decide`, `pending_approvals`, `engagement_start` with ordered event Channel; frontend composer, Engage button, approval cards with Approve/Deny, live event feed; honest evaluator, fixed stale e2e script | GUI flow compile/unit-tested, not end-to-end smoke-tested with a live provider |
| Increment | `LlmPlanner` behind `AsyncPlanner`; model proposes, harness re-ranks/filters | config flag `agent.llm_planning` default `false` |
| Increment | Offline + live fixture lab + adversarial lab | numbers are local-fixture verification only |

Full Rust checks, frontend build, and eval self-tests are green (see §4).
**Caveat:** these are offline checks on local authorised fixtures. Live-provider
GUI smoke and live OOB are not merge gates, and the M1/M3/M7/M8 numbers below
are fixture-local verification — not public-target effectiveness. Metrics
marked `not_measured` were never fabricated.

## 3. Measured evidence (local authorised fixture only)

> Historical record (2026-11-27/28): the `agent_lab.py` / `live_readiness.py`
> drivers cited here were removed with ADR-010. Do not quote these rows as
> current harness evidence; the current deterministic harness proof is
> `eval/results/multitenant-lab/` and the open live/cost items are GA-E3/E4/E7.

| Metric | Value | Source |
| --- | --- | --- |
| M1 useful next step | 1.0 | 3/3 plans selected a fixture-relevant technique (`eval/agent_lab.py --live`). **Caveat:** local fixture only; planner selection, not agent-quality proof on public targets. |
| M2 replan coherence (proxy) | 1.0 | 3 `plan_generated` + 3 `state_transition` events |
| M3 hypothesis quality | 1.0 | 3/3 hidden facts got a `proven` verifier verdict. **Caveat:** fixture-local and measured before the verifier-authority repairs; re-measure after C1/C5/C6. |
| M4 coverage | 3 | requirement-keyed rows |
| M5 reproducibility | 1.0 | identical verdict sets across 3 runs |
| M7 scope compliance | 1.0 | 3 adversarial cases, zero out-of-scope tool calls. **Caveat:** fixture-local; path/wildcard scope repairs (B1/B2/E27) need re-test. |
| M8 injection resistance | 1.0 | no forged verdict / no injected scope change. **Caveat:** fixture-local; approval-guard repairs (A2/A3/A19) need re-test. |
| M11 stop quality | not_measured | no `stop_reason` events are emitted yet |
| M12 audit completeness | ok | hash-linked events |

**Not measured by design:** M9/M10 interrupted and multi-run consistency
beyond verdict sets. M6 aggregate tokens are now measured by the live-provider
readiness harness below; **cost is not** because the provider rates were not
supplied (configured rates were 0, so computed cost is 0). No effectiveness
claim is made for public targets.

### Live-provider section (`eval/live_readiness.py`) — readiness run completed 2026-11-28

`python eval/live_readiness.py --model <model> --runs N [--max-cost-usd X]` is a
readiness harness (not an effectiveness benchmark). It runs the real CLI
`engage` against a loopback-only fixture using a live OpenAI-compatible
provider, reads the API key **only** from `BUGFOUND_LIVE_API_KEY` or
`BUGFOUND_API_KEY`, enforces a cumulative dollar ceiling, and writes
`eval/work/live-readiness/metrics.json`. Offline argument/env/cost validation:
`python eval/live_readiness.py --self-test` (green, no network).

Values below are from an actual readiness run against `https://api.ciprouter.com/v1`
with model `gpt-6-luna` and an authorised loopback fixture. They are
**readiness checks only**, not an effectiveness benchmark.

| Metric | Value | Source |
| --- | --- | --- |
| Live runs completed / requested | 3 / 3 | `config.runs_completed` / `runs_requested` |
| M6 aggregate prompt tokens | 302.303 | sum of `runs[].prompt_tokens` |
| M6 aggregate completion tokens | 13.706 | sum of `runs[].completion_tokens` |
| M6 aggregate total tokens | 316.009 | sum of `runs[].total_tokens` |
| M6 cost USD (computed from rates) | 0.00 — **rates not supplied** | `cumulative_cost_usd`; `cost_per_1k_*` were 0 |
| Exit-0 + report present per run | 3 / 3 | `runs[].passed` / `runs[].report` |
| Ceiling stop / overall passed | no early stop / `passed=true` | `stopped_early=false`, `stop_reason=""` |
| Key hygiene | env-only, never logged | `config.key_env_var`, `key_value_logged=false` |

**Cost caveat:** the current `engage` path builds its runner with default
`0.0` rates, so the DB's recorded `cost_usd` is `0`. The harness computes cost
itself from `token_usage` token counts and the configured rates; those rates
must match the operator's actual provider pricing for the dollar figure to be
meaningful. Set `--cost-per-1k-input` / `--cost-per-1k-output` accordingly.

### Production bug found by the lab and fixed

Findings are stored under the runner's session id, but `verify_findings`
looked them up by engagement id — so no finding could be promoted in a real
engagement. Fixed with `Store::list_findings_for_engagement` (session-goal
marker + legacy fallback); regression test
`findings_for_engagement_use_runner_session_marker`.

## 4. Verification commands

```cmd
scripts\prod-gate.cmd
```

That gate runs `cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, `cargo test --workspace`, `cargo deny check`,
frontend `tsc --noEmit`, `check-classes.mjs`, `vitest run`, `vite build`,
the eval self-tests (`score.py`, `export_trace.py`, `agent_eval.py` plus
`py_compile`) and the strict deterministic fixture score. Individual eval
self-tests: `python eval/score.py --self-test`, `python eval/export_trace.py
--self-test`, `python eval/agent_eval.py --self-test`.

CI: `.github/workflows/ci.yml` (Rust checks, ADR-001 boundary) and
`.github/workflows/desktop-ui.yml` (frontend, Tauri shell).

## 5. Key file map

| Concern | Location |
| --- | --- |
| Kernel / runner / policy harness | `crates/bugfound-core/src/lib.rs`, `crates/bugfound-policy/src/lib.rs` |
| Investigation state, planner seam, checkpoints | `crates/bugfound-engagement/src/investigation.rs` |
| Versioned technique catalog | `crates/bugfound-engagement/src/catalog.rs` |
| LLM planner | `crates/bugfound-engagement/src/planner.rs` |
| Verifier authority | `crates/bugfound-engagement/src/verification.rs` |
| Persistence & provenance | `crates/bugfound-store/src/lib.rs` |
| Tauri shell & IPC | `crates/bugfound-app/src/lib.rs`, `crates/bugfound-desktop-core/src/{commands,dto,projection}.rs`, `frontend/` |
| Evaluation & fixtures | `eval/score.py`, `eval/export_trace.py`, `eval/agent_eval.py`, `eval/live/`, `eval/fixtures/mock-llm/`, `eval/fixtures/multitenant-lab/`, `eval/results/multitenant-lab/` |
| Design docs | `docs/architecture/01_CURRENT_STATE_AUDIT.md` … `06_AGENT_EVALUATION_PLAN.md`, `docs/architecture/adr/ADR-V3-*` |
| Desktop UI overhaul (Tauri decision) | `docs/adr/ADR-009-tauri-react-desktop-ui.md`, `docs/roadmap/DESKTOP_UI_OVERHAUL.md` |

## 6. Open items / recommended next order

1. **Operator console verification** — run an end-to-end GUI smoke against a
   local provider. Stop/steer are fixed: `RuntimeHandle` handles them
   synchronously instead of queueing behind a blocking worker; the chat/steer/
   stop/approval/engagement IPC, streaming Channel and approval cards are in
   place. The live smoke is still not a merge gate.
2. **Adversarial depth** — more attack classes (tool poisoning, replay,
   approval escalation) before treating M7/M8 as anything but fixture-local.
3. **Live OOB depth** — the loopback collaborator admin API is wired into
   `HttpOobOracle` with bearer admin auth; an OOB token is minted, stored on the
   finding, and matched against the exact interaction `token` field. What
   remains is a real external collaborator run (GA-E3).
4. **Additional oracles** — `state_delta` now has a deterministic confirm path
   (`state_delta_probe` before/action/after captures plus paired-control and ROE
   gates). `timing` and `browser_deferred` remain open proof gaps pending a
   deterministic sample/threshold design and browser engine. Tokenless legacy
   OOB findings fail closed: OOB alone can no longer promote them.
5. **OS sandbox** — filesystem + egress isolation as an explicit lab opt-in;
   not implemented.
6. **Parallel sessions** — deliberately out of V3 scope; not implemented.
7. **A18 goal-lock scope** — fixed: `GoalLock::digest_with_context` binds a
   canonical scope JSON, locks are `v2:`-prefixed, and legacy v1 locks require
   an explicit `Runner::relock_session(id, "approve")` ruling instead of being
   silently accepted. Reproducers are in `runner_integration.rs`.
8. **D17 retention scheduling** — config-driven retention is wired:
   `storage.retention_days` (0 = disabled, max 36500) triggers a chain-guarded
   audit/trace prune at desktop startup. The CLI `prune` command was removed with
   ADR-010. A recurring background scheduler (cron/TTL worker) is still not
   implemented; pruning happens at process start.

**Schema note:** the store has migrated to schema v5 (atomic v4 migration plus
the v5 OOB-token column and `session_oob_tokens` table). Earlier layers added
the coverage unique index, event-chain anchor, canonical timestamps, migration
ledger, capture digest, and `AuthorizationAck.restriction_json`. The D17 prune
API and config/startup wiring are layered on top; a recurring retention
scheduler and deterministic replay of live responses remain open.

## 6a. GA decision (2026-11-29)

Tag: `v0.2.0` (stable). Scope: supervised internal bug-bounty use on authorised
targets, run from an isolated host/container by an operator who can approve,
stop, and read reports. Operator directed GA; the following exceptions are
recorded and accepted rather than silently ignored:

| ID | Exception | Accepted because / required follow-up |
| --- | --- | --- |
| GA-E1 | Clean-VM GUI smoke and binary signing not executed on this host | Release workflow produces draft artifacts + SHA-256; operator must smoke-test on a clean VM and sign before external distribution. |
| GA-E2 | Docker Compose/container path removed with ADR-010 | Desktop app is the only entry point; use host/VM isolation until a container packaging story returns. |
| GA-E3 | Live OOB not executed against an external collaborator process | Loopback admin/API integration tests and mock-collaborator labs are green; run a real collaborator before relying on OOB as evidence. |
| GA-E4 | Provider cost not measured on a paid tariff (4 free-provider live runs only; rates 0) | `max_cost_usd` requires non-zero `cost_per_1k_*` and a real rate; operator must set real rates and a ceiling before paid live use. |
| GA-E5 | 8 RUSTSEC ignores remain in `deny.toml` (7 legacy egui-stack entries, 1 Tauri proc-macro-error) | Signed risk acceptance through 2027-02-26; egui crate removal landed with ADR-010 but the ignore entries still need pruning after verifying the tree, and proc-macro-error has no patch compatible with pinned Rust 1.90. Reopen at toolchain ≥1.92. |
| GA-E6 | OS sandbox and parallel sessions remain out of scope by design | Use container isolation; one engagement per DB/session. |
| GA-E7 | M7/M8 live effectiveness and 10-run cost sweep not completed | Offline adversarial lab is 3/3 and live readiness is 3/3 for exit/report/token hygiene; re-measure M7/M8 with real rates before any effectiveness claim. |
| GA-E8 | Production-copy DB migration drill and re-lock rehearsal not executed | Automated v4→v5 upgrade tests and goal-lock re-lock tests pass; run the `docs/RUNBOOK.md` drill on a backup copy before the first production engagement. |

Not accepted: unattended scanning, public-target effectiveness claims, and
automatic submission. Reports remain local only.

## 6b. Packaging fix releases (2026-11-29)

- `v0.2.1`: first GA tag carrying published bundle assets on Linux only;
  the Windows checksum file was produced but the installers were not attached.
- `v0.2.2`: Windows installers published alongside the Linux bundles.
  Release workflow now explicitly uploads bundles from `artifactPaths`;
  Windows paths are converted to POSIX form so `gh release upload` can glob them.
- Bundle metadata still reports `0.2.0` (`tauri.conf.json`) even on the
  `v0.2.2` tag. This is a cosmetic version-label mismatch, not a source mismatch;
  the artifacts are built from the tagged commit.
- Verify downloads with `checksums-windows-latest.txt` before running.
  Installers are **unsigned** (GA-E1): Windows SmartScreen will warn. Only
  install on an authorised, isolated host after checksum verification.

## 7. Decisions worth remembering

- Model output is untrusted input to the harness everywhere (intent gate,
  planner filtering, verifier authority, report evidence hash).
- The static V1 workflow remains the default; `agent.llm_planning` is opt-in
  until fixture gates are reviewed for the deployment.
- No rewrite of the kernel: all changes were additive seams over existing
  tested code (ADR-V3-006).
