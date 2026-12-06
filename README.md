# BugFound

BugFound is a Rust workspace for LLM-driven bug-bounty assistance. A runner
calls an OpenAI-compatible model, the model requests tools, a policy layer
checks those requests, and results are written to SQLite. Findings are checked
against tool-produced bytes and rendered into a Markdown report in the local
workspace.

This is a prototype. It has no submission path, no browser engine, no OS
sandbox, and no recorded benchmark results. For what the code actually does,
read the call sites listed in `docs/PRODUCTION_PLAN.md`. For what is absent,
read `docs/REMAINING_GAPS.md`. For how to check the current state, run the
commands in `docs/PRODUCTION_PLAN.md` §4; no test count is recorded here.

The V3 agent-driven work (investigation state, planner seam, versioned technique
catalog, verifier authority, Tauri shell, and local evaluation labs) is
summarised honestly in [`docs/V3_STATUS.md`](docs/V3_STATUS.md). No effectiveness
claim is made for public targets.

## Workspace

| Crate | Role |
| --- | --- |
| `bugfound-kernel-traits` | Ports used by the runner: `Domain`, `GoalLock`, `PromptContributor`, `ToolResultSink`, `ProgressObserver`. |
| `bugfound-core` | Runner step loop, budgets, approvals, inbox, execution coordinator, event bus, compaction, monitor. |
| `bugfound-llm` | OpenAI-compatible chat client, tool schemas, model discovery, typed errors. |
| `bugfound-tools` | Tool registry and implementations: filesystem, shell, HTTP, DNS, findings, artifacts, fuzzing, diffing, sequencer, OOB simulation, active scan. |
| `bugfound-policy` | `ask` / `full_auto` modes, allow/ask/deny decisions, scope parsing and target matching. |
| `bugfound-store` | SQLite (WAL) tables for sessions, messages, approvals, events, budgets, findings, captures, coverage, hypotheses, traces and reports. |
| `bugfound-engagement` | Brief ingestion, ROE classification, WSTG planning, role-scoped runs, finding verification, report building. |
| `bugfound-proxy` | Bounded HTTP/CONNECT intercepting proxy with a scope gate. |
| `bugfound-collaborator` | Self-hosted HTTP/DNS interaction listener for OOB checks. |
| `bugfound-desktop-core` | Shared desktop state, config and redacted view models used by the shell. |
| `bugfound-app` | New Tauri 2 desktop shell; renders the React frontend in `frontend/`. |

`research/` holds third-party source clones kept for reference; they are
git-ignored and are not part of the build.

## Security audit skill

BugFound vendors the [Cloudflare security-audit skill](skills/security-audit/SKILL.md)
as a pinned, MIT-licensed review methodology and report-validation toolkit. See
[`skills/security-audit/DEPENDENCY.md`](skills/security-audit/DEPENDENCY.md) for
the upstream commit, license, verification status, and update process. It is not
a Rust build dependency and does not authorize testing any target; BugFound's
scope and operator-approval controls still apply.

## Behavior implemented in code

- **Runner**: one LLM call per step, then tool execution, then a persisted
  result. State transitions are owner/lease guarded; stale sessions can be
  recovered. `CompactionV2` summarizes older turns. `open_conversation`,
  `chat_turn` and `run_goal_stream` keep one session across messages and stream
  assistant deltas when the provider supports it; `steer` admits a message at
  the next step boundary of a running session.
- **Policy**: a target must match an in-scope rule and no out-of-scope rule.
  Relative prefixes in a brief (`providers.`) are anchored to the program apex.
  Path-scoped exclusions (`host/help/*`) apply to that path only.
- **Approvals**: a risky call parks the session with a pending approval row.
  A transaction records the approval, its deferred calls and the state change;
  resolution is guarded by `status='pending'` and an expiry timestamp.
- **Budgets**: step, tool, network, RPM and token counters live in
  `session_budgets` and `token_usage`; the runner checks them at step and tool
  boundaries.
- **HTTP egress**: the tool resolves the host, checks the address against
  blocked IPv4/IPv6 ranges, pins the connection, disables proxies by default,
  and re-checks scope on each manual redirect.
- **Evidence**: the HTTP tool mints a canary, puts it in the real request, and
  stores raw request/response bytes. The verifier reads those stored bytes;
  model-supplied evidence fields are advisory.
- **Falsification**: `save_finding` requires five non-empty fields when
  `require_falsification` is on. `validate_finding` is a local contract
  pre-flight with no store lookup; it is not evidence validation.
- **Report**: a canonical Markdown renderer writes Executive Summary, Scope &
  ROE, Methodology, Findings, Coverage, Timeline and Appendices into the
  workspace. Redaction is applied at report and UI output boundaries.

## Running BugFound

There is exactly one user interface: the Tauri 2 desktop app in
`crates/bugfound-app` plus the React frontend in `frontend/`. There is no CLI
and no second (egui) shell; ADR-010 records that decision.

### Developer loop (hot reload)

```bat
dev.bat
```

That is the equivalent of `bun run dev`: it starts the Vite dev server on port
1420, compiles the Rust shell and opens the window. Edits under `frontend/`
reload instantly through Vite HMR; edits in Rust rebuild and relaunch the
window. `dev.bat info` prints the toolchain/project report without launching.

The same loop without the wrapper, in two terminals:

```sh
corepack pnpm --dir frontend dev        # terminal 1: Vite + HMR
cargo run -p bugfound-app               # terminal 2: Rust shell, debug build
```

`tauri dev`, which drives both sides itself (including automatic Rust rebuild
on save), is what `dev.bat` runs: `frontend\node_modules\.bin\tauri.CMD dev`
from `crates/bugfound-app`.

### Packaged build

```sh
corepack pnpm --dir frontend install && corepack pnpm --dir frontend build
cd crates/bugfound-app && ..\..\frontend\node_modules\.bin\tauri.CMD build
```

Or just push a `v*` tag: `.github/workflows/release.yml` builds the frontend,
bundles the installers (MSI/NSIS on Windows, deb/rpm/AppImage on Linux) and
attaches them to a **draft** GitHub release. Nothing is published until code
signing and macOS notarization are configured.

### Configuration

The app reads `bugfound.toml` from the per-user config directory
(`%APPDATA%\BugFound\bugfound.toml` on Windows) and falls back to the current
directory; the SQLite database defaults to
`%LOCALAPPDATA%\BugFound\bugfound.db`. Every key, including the scope and ROE
sections, is documented in `config/bugfound.example.toml`. Settings saved from
the UI are merged into the existing file, so unknown keys are preserved.

## Verification

Run from the repository root:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
cargo deny check
python -m py_compile eval/score.py eval/export_trace.py
python eval/score.py --dir eval/results/example-synthetic \
  --manifest eval/results/example-synthetic/manifest.json \
  --replay eval/results/example-synthetic/replay.jsonl --strict
```

CI runs the Rust checks on Linux and Windows, installs `cargo-deny`, and
enforces the `bugfound-core` domain-boundary check from ADR-001. The toolchain
is pinned to `1.90.0` in `rust-toolchain.toml`.

## Evaluation

`eval/` contains a scorer, a trace exporter, an evaluator and local fixtures.
`eval/results/example-synthetic` is invented data used to check the scorer's
arithmetic. No effectiveness number is recorded in this repository. See
`eval/README.md` and `docs/evaluation.md`.

## Scope boundaries

The code does not include: a browser engine, distributed execution, a
submission path, a maintained fuzz corpus, a performance benchmark, or an OS
sandbox. The shell tool runs an explicit short allowlist. A live engagement
still needs an isolated host and operator review of the local report. See
`docs/REMAINING_GAPS.md` and `docs/threat-model.md`.

Licensed under the MIT License — see `LICENSE`.
