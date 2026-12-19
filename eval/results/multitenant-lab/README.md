# Deterministic end-to-end fixture (multitenant-lab)

This directory is the scored artifact set for the offline mock-provider
engagement (`eval/fixtures/mock-llm/server.py` + `eval/fixtures/multitenant-lab/server.py`).
It proves the harness wiring end to end: seeded scope target, scope gate, HTTP
capture, `validate_finding`, canary verifier, verifier child session, Markdown
report with evidence SHA-256, trace export and `score.py --strict`.

It is a **harness fixture, not a benchmark or effectiveness measurement**. The
provider is a scripted mock, the model token counts are fixed (1/1 per mock
call), and no public target or real provider was used.

## Files

| File | Purpose |
| --- | --- |
| `report.md` | Rendered engagement report (`F-001`, Medium, CVSS 6.1, CWE-79). |
| `manifest.json` | Ground truth for the fixture (`F-001`, reflected XSS, CWE-79). |
| `finding-map.json` | Maps the report heading to the run's finding id for verdict inheritance. |
| `engagement-replay.jsonl` | Verbatim copy of the workspace `replay-<id>.jsonl`. |
| `trace.jsonl` | Raw `trace_events` export from the engagement SQLite DB. |
| `replay.jsonl` | Joined replay fed to `score.py`. |
| `run.log` | stdout/stderr of the mock engagement run. |
| `score.json` | Recorded `score.py --json --strict` output. |

## Reproduce

Start the two loopback fixture servers (the lab is vulnerable **only** on
loopback; never point it elsewhere), then run the live harness with a mock key:

```sh
python eval/fixtures/multitenant-lab/server.py 8098
python eval/fixtures/mock-llm/server.py 8097
set BUGFOUND_API_KEY=mock-key
set BUGFOUND_BASE_URL=http://127.0.0.1:8097/v1
set BUGFOUND_MODEL=mock-bounty-1
cargo run --manifest-path eval/live/Cargo.toml -- ^
  --brief eval/fixtures/multitenant-lab/brief.txt ^
  --workspace eval/work/mock --max-steps 30 --max-rounds 1
python eval/export_trace.py eval/work/mock/bugfound.db trace.jsonl
python eval/export_trace.py eval/work/mock/bugfound.db replay.jsonl ^
  --merge eval/work/mock/replay-<id>.jsonl
python eval/score.py report.md --manifest manifest.json ^
  --finding-map finding-map.json --replay replay.jsonl --json --strict
```

Recorded result: `recall=1.0`, `precision=1.0`, `tokens_per_finding=26`,
`runs_observed=1`; `false_positive_rate` and `reproducibility` are
`not_measured` because one deterministic run has no negative hypotheses and no
second engagement run. The score intentionally does not claim more.
