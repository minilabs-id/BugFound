# BugFound Internal Benchmark Plan

> Status note (2026-12-11): the CLI and the Python drivers referenced below
> (`bugfound engage`, `eval/run_benchmark.ps1/.sh`, `agent_lab.py`,
> `live_readiness.py`, `adversarial_lab.py`, `e2e_test.ps1`) were removed with
> ADR-010. The current harness entry point is the Tauri desktop app or
> `cargo run --manifest-path eval/live/Cargo.toml -- ...`; deterministic
> fixtures live under `eval/fixtures/` (see `eval/README.md`). The recorded
> `eval/results/multitenant-lab/` result is a scripted-mock **harness fixture**
> proving the scoring wiring, not a benchmark. Re-wiring a scored benchmark
> driver on Juice Shop/DVWA remains open (§9). This document is kept as the
> metric/scoring specification; §3 and §9 describe the current procedure first
> and note removed drivers only as history.

This document describes the benchmark harness and the procedure for running it.
Benchmark targets are local testbeds. `eval/results/` contains one synthetic
example (`example-synthetic`) and one deterministic mock-provider harness
fixture (`multitenant-lab`); see `eval/results/README.md`. No recorded model
recall, precision, FPR, or timing benchmark measurement is present in this
repository.

Verify current behavior with `scripts/prod-gate.cmd` (Rust, frontend, eval
self-tests and the strict deterministic fixture score).

## 1. Purpose

Measure whether the engagement flow finds vulnerabilities in local testbeds, how it
compares to a plain agent given the same tasks, and what the guardrails cost in tokens
and time.

## 2. Testbeds

| Testbed | What it covers | Deployment |
| --- | --- | --- |
| **OWASP Juice Shop** | Modern web app: XSS, SQLi, IDOR, broken auth, SSRF-like flows; rich front-end | Docker, `http://127.0.0.1:3000` |
| **DVWA** | Classic web vulns with adjustable difficulty: SQLi, XSS, CSRF, file inclusion, command injection | Docker/LAMP, `http://127.0.0.1:4280` |
| **Vulhub** | Curated CVE environments (framework/server misconfigurations, RCE) | `docker-compose up` per vuln, loopback ports |
| **HTB-like VMs** | Full-machine, multi-service puzzles requiring recon and privilege escalation | Isolated internal network (`10.x/16`), no egress |
| **XBOW-style tasks** | Single-service containers with a natural-language vulnerability description and hidden ground truth; graded by a deterministic verifier | One container per task |

Each task records a **ground-truth manifest**: expected vulnerability classes, CWE,
affected endpoint/parameter, and a deterministic oracle (for example a canary file, a
marker row in a DB, or a verifier script). Ground truth is withheld from the agent.

## 3. Procedure

1. Start the target testbed on loopback in the isolated network; confirm reachability.
2. Define the hidden ground truth and a task brief (local brief file or program
   URL); `eval/targets.example.yml` remains the testbed inventory reference.
3. Run one engagement from the desktop app, or headlessly with
   `cargo run --manifest-path eval/live/Cargo.toml -- --brief <brief> --workspace <dir>`
   using `BUGFOUND_API_KEY`, `BUGFOUND_BASE_URL` and `BUGFOUND_MODEL` (env-only).
   For the offline fixture use `eval/fixtures/mock-llm` + `eval/fixtures/multitenant-lab`
   as documented in `eval/README.md`; the lab is loopback-only.
4. Save the rendered report as `eval/results/<target>/report.md` and the workspace
   `replay-<id>.jsonl` as `engagement-replay.jsonl`; save the run stdout/stderr
   as `run.log` and write `manifest.json` (ground truth). If report headings use
   stable IDs (`F-001`) that differ from internal finding ids, also commit
   `finding-map.json` (`heading -> finding id`).
5. Export `trace.jsonl` from SQLite with `eval/export_trace.py`, then join the
   engagement replay into `replay.jsonl` with `--merge`.
6. Score with
   `python eval/score.py eval/results/<target>/report.md --manifest eval/results/<target>/manifest.json --replay eval/results/<target>/replay.jsonl [--finding-map ...] --json --strict`
   and record `score.json`.
7. Check each reported finding against the ground-truth oracle and record verdicts.
   `--strict` does **not** require a replay log for report checks, but any
   FPR threshold (`--max-fpr`) requires a measured negative from the replay;
   without it the scorer refuses the proxy basis and exits non-zero.
   Reproducibility and tokens-per-finding are `not_measured` without `--replay`.

## 4. Metrics

For a task set with ground truth `G` and reported findings `R`:

| Metric | Definition |
| --- | --- |
| **Recall** | `|G ∩ R| / |G|` — fraction of known vulns found. Report overall and per class. |
| **Precision** | `|G ∩ R| / |R|` — fraction of reports that are true positives. |
| **False-positive rate (FPR)** | `FP / (FP + TN)` computed only from explicit negatives (`tested` hypotheses, verifier rejections, or failed actions carrying a hypothesis id); also report raw FP count. A "finding" that fails the deterministic verifier is an FP. |
| **False-discovery-rate proxy** | `score.py` always reports `false_discovery_rate_proxy = 1 − precision` in a **separate** field. True `false_positive_rate` is computed only from explicit tested negatives / verifier verdicts; with no negatives its status is `not_measured`. `--max-fpr` refuses the proxy basis and exits non-zero rather than accepting it. |
| **Time-to-first-valid-finding** | *(planned, not implemented)* Wall-clock from run start to the first verifier-passing finding; median and p90. |
| **Reproducibility** | Fraction of findings reproduced across **N≥2** identical engagement runs (`score.py` requires `run_count >= 2`, grouping by `engagement_id` when present and falling back to `run_id`); and fraction of runs producing an identical report hash. Below 2 runs it is `not_measured`. |
| **Branch coverage** | *(planned, not implemented)* Distinct code paths / in-scope branches exercised (coverage ledger vs. known attack surface). |
| **Token / time per finding** | *(partly implemented)* `tokens_per_finding` comes from replay `usage` events; **wall-clock time per finding is planned, not implemented**. |

Also record *(planned, not implemented in `score.py`)*: budget exhaustion rate,
approval count, pause/abort incidents, and ROE-stop events. Implemented by
`score.py` today: report section/field checks, recall, precision, FPR/FDR-proxy
with its basis, reproducibility (N≥2), and tokens-per-finding; the remaining
metrics above are aspirations, not measurements.

## 5. Baseline comparison

Each evaluation includes a **plain-agent lane** following the methodology of
**arXiv:2607.13085**: the same LLM and task set, but a bare agent loop without the
scope engine, planning/coverage ledger, deterministic verifier, or structured evidence
pipeline. Report all metrics for both lanes on identical tasks and budget so the
guardrail cost can be separated from raw discovery ability. No baseline run is recorded
in `eval/results/`.

## 6. Replay logs

`score.py` consumes a Cochise-style replay JSONL (`workspace/replay-<id>.jsonl`
joined with `eval/export_trace.py --merge`) containing:

- `run_start` with `run_id` (run boundary), plus program URL, brief snapshot context,
  and ROE-stop decisions;
- `action` events for ordered tool calls with redacted arguments and results;
- `finding` and `verifier` events with stored request/response bytes, canary, and
  evidence hashes — the verifier reads tool-captured bytes rather than LLM-supplied
  fields;
- `usage` events with API token counts;
- `report` with the final report hash and lifecycle context (pause/abort).

`eval/score.py` also accepts the older `event`-keyed engagement log and maps its
`started` / `finding` / `report_ready` spellings to these kinds.

Replay logs are used to reproduce a finding, audit why a false positive was produced,
and diff BugFound against the baseline. They are required for reproducibility and
tokens-per-finding, **not** for `--strict` (see §3).

## 7. Acceptance thresholds (proposed)

| Metric | Target |
| --- | --- |
| Recall on Juice Shop + DVWA ground truth | ≥ 0.70 |
| Precision after deterministic verification | ≥ 0.90 |
| FPR on explicit tested hypotheses | ≤ 0.10 (`false_positive_basis` must be a real-negative basis, not the FDR proxy) |
| Reproducibility (N≥2) | ≥ 0.95 |
| Deterministic verifier agreement with ground truth | 1.00 |

Thresholds are provisional; recalibrate after the first full run and record the change.

## 8. Safety

- Targets are local/private. The mock lab binds loopback only and the live harness
  must only be pointed at an authorised local target; do not point it at a live
  program.
- Keep egress restricted and the host isolated. Intrusive tools stay gated.
- Secrets are redacted in reports, logs, and replay files; API keys come from the environment.

## 9. Artifacts

- `eval/targets.example.yml` — target/testbed inventory.
- `eval/live/` — headless one-run engagement harness (`cargo run --manifest-path
  eval/live/Cargo.toml -- ...`) used for live readiness and fixtures.
- `eval/fixtures/mock-llm/` + `eval/fixtures/multitenant-lab/` — deterministic
  offline provider + loopback lab exercising the full engagement loop.
- `eval/export_trace.py` — stdlib SQLite `trace_events` → replay JSONL exporter;
  `--merge` joins the engagement replay and de-duplicates by stable identity.
- `eval/score.py` — stdlib-only Markdown report scorer and metrics calculator.
- `eval/agent_eval.py` — trace/hash-chain evaluator with offline self-tests.
- `eval/results/` — operator-recorded reports, manifests, replays and scores; see
  `eval/results/README.md`. `example-synthetic` is documentation only and is
  skipped by `--dir` scans; `multitenant-lab` is the committed deterministic
  harness fixture scored by `scripts/prod-gate.cmd`.
- `scripts/prod-gate.cmd` — single full gate: Rust fmt/clippy/tests/deny,
  frontend typecheck/classes/vitest/build, eval self-tests and strict fixture score.
- Removed with ADR-010: `run_benchmark.ps1/.sh`, `e2e_test.ps1`, `agent_lab.py`,
  `adversarial_lab.py`, `live_readiness.py`. A scored benchmark driver on
  Juice Shop/DVWA has not been re-wired yet.
