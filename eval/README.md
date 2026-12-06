# BugFound evaluation harness

This directory holds the report scorer (`score.py`), the trace exporter
(`export_trace.py`) and the trace evaluator (`agent_eval.py`). They operate on
artifacts produced by the desktop app: a SQLite store and a rendered Markdown
report. No measured effectiveness data is stored here; `results/example-synthetic`
is invented data used to check the scorer's arithmetic.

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
    └── example-synthetic/ # invented data used to check arithmetic (not scored)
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
