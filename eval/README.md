# BugFound evaluation harness

This directory holds the report scorer (`score.py`), the trace exporter
(`export_trace.py`) and the trace evaluator (`agent_eval.py`). They operate on
artifacts produced by the desktop app: a SQLite store and a rendered Markdown
report. No effectiveness benchmark is stored here; `results/example-synthetic` is
invented arithmetic-check data and `results/multitenant-lab` is a deterministic
scripted-mock harness fixture (wiring evidence, not a benchmark).

The CLI-driven drivers (`agent_lab.py`, `adversarial_lab.py`, `live_readiness.py`,
`repeat_lab.py`, `run_benchmark.*`, `e2e_test.ps1`, `mock_llm.py`,
`fixture_server.py`) were removed together with the CLI (ADR-010). The checks they
covered now run as Rust tests (`cargo test --workspace`) and in the
`desktop-ui` CI job.

## Layout

```
eval/
├── README.md              # this file
├── score.py               # stdlib-only report + metrics scorer
├── export_trace.py        # stdlib SQLite trace_events -> replay JSONL exporter
├── agent_eval.py          # trace evaluator (hash chain, ratios, tamper checks)
├── targets.example.yml    # local testbeds + expected vuln classes (copy to targets.yml)
├── golden.example.json    # small ground-truth manifest example (not a result)
├── fixtures/              # local briefs/assets used by operators and tests
├── work/                  # scratch dirs (gitignored)
└── results/               # operator-recorded reports + replays (tracked)
    ├── example-synthetic/ # invented data used to check arithmetic (not scored)
    └── multitenant-lab/   # deterministic mock-provider harness fixture
```

## Where the artifacts come from

The desktop app writes its SQLite store to `%LOCALAPPDATA%\BugFound\bugfound.db`
on Windows (or `storage.path` from `bugfound.toml`), and the rendered report into
the engagement workspace. Export and score them by hand:

```sh
# 1. export the tamper-evident trace for an engagement/session
python eval/export_trace.py "%LOCALAPPDATA%\BugFound\bugfound.db" trace.jsonl

# 2. score the rendered report against a ground-truth manifest and the trace
python eval/score.py --dir <engagement-dir> \
    --manifest <engagement-dir>/manifest.json \
    --replay trace.jsonl --strict

# 3. self-tests that need no model, no network and no store
python eval/score.py --self-test
python eval/agent_eval.py --self-test
```

`python -m py_compile eval/score.py eval/export_trace.py eval/agent_eval.py` is
part of CI. Anything recorded under `results/` is operator-supplied: state the
provider, model, budget and isolation used, and never quote an effect size from
the synthetic fixture.

## Deterministic end-to-end fixtures (no API key, no network)

`fixtures/mock-llm/server.py` is a tiny OpenAI-compatible scripted server and
`fixtures/multitenant-lab/server.py` a loopback lab that mirrors a multi-tenant
SaaS surface (reflected/stored XSS, IDOR, CSRF, open redirect, SSRF-shaped,
missing authorization, header-echo diagnostics). Together they exercise the full
engagement loop — seeded target URL, scope gate, HTTP capture, canary
verification, verifier child session (`role_result`), report and evidence
artifact — without any provider quota:

```sh
python eval/fixtures/multitenant-lab/server.py 8098
python eval/fixtures/mock-llm/server.py 8097
set BUGFOUND_API_KEY=mock-key
set BUGFOUND_BASE_URL=http://127.0.0.1:8097/v1
set BUGFOUND_MODEL=mock-bounty-1
cargo run --manifest-path eval/live/Cargo.toml -- \
    --brief eval/fixtures/multitenant-lab/brief.txt \
    --workspace eval/work/mock --max-steps 30 --max-rounds 1
```

A healthy run ends with `1 verified findings (0 candidates excluded)`, the
report lists `F-001`, and the scope-seeded target (`http://127.0.0.1:8098/`) is
the URL the HTTP tools actually called. The lab is intentionally vulnerable and
bound to loopback only; never point it at a real host.

The recorded run lives in `eval/results/multitenant-lab/` (report, manifest,
finding map, joined replay, `score.json`). Re-score it with:

```sh
python eval/score.py eval/results/multitenant-lab/report.md \
    --manifest eval/results/multitenant-lab/manifest.json \
    --finding-map eval/results/multitenant-lab/finding-map.json \
    --replay eval/results/multitenant-lab/replay.jsonl --json --strict
```

`scripts/prod-gate.cmd` runs the eval self-tests, `py_compile` and this strict
fixture score after the Rust and frontend gates.

