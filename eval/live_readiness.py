#!/usr/bin/env python3
"""Live-provider readiness harness for BugFound V3 (P2 eval work).

Runs the real CLI ``engage`` command against a **live** OpenAI-compatible
provider, using an authorised loopback fixture as the target. It verifies that:

* the CLI exits 0 and writes a report for every run;
* token usage is persisted in the SQLite ``token_usage`` ledger;
* the API key is supplied only through the environment (never a CLI argument,
  never printed, never written to config in clear text);
* cumulative cost stays inside ``--max-cost-usd`` (computed here from token
  counts and the configured rates).

This is READINESS VERIFICATION, not an effectiveness benchmark. No public
target is contacted and no result is claimed here. The operator runs this
harness and fills in the ``live-provider`` section of ``docs/V3_STATUS.md``.

Note on cost: the current ``engage`` path builds its runner with
``AgentConfig::default()`` rates (0.0), so the DB's per-row ``cost_usd`` is 0
even though token counts are real. Cost is therefore computed in this harness
from ``token_usage`` prompt/completion counts and the rates written to
``[llm]``. Both figures are reported; the computed one drives the ceiling.

Usage:
    python eval/live_readiness.py --model gpt-4o-mini --runs 3
    python eval/live_readiness.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any, Sequence

# Reuse the existing loopback fixture helpers instead of duplicating them.
from agent_lab import ROOT, free_port, minimal_env

DEFAULT_BINARY = ROOT / "target" / "debug" / "bugfound"
DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_BRIEF = ROOT / "eval" / "fixtures" / "agent" / "brief.txt"
DEFAULT_OUT = ROOT / "eval" / "work" / "live-readiness" / "metrics.json"
FIXTURE_SERVER = ROOT / "eval" / "fixture_server.py"

MAX_RUNS = 20
RUN_TIMEOUT_S = 600
KEY_ENV_CANDIDATES = ("BUGFOUND_LIVE_API_KEY", "BUGFOUND_API_KEY")
RATE_INPUT_ENV = "BUGFOUND_COST_PER_1K_INPUT"
RATE_OUTPUT_ENV = "BUGFOUND_COST_PER_1K_OUTPUT"

# Token-like shapes that must never reach an on-disk log.
_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b[Bb]earer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])"),
)


def now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--binary", type=Path, default=DEFAULT_BINARY, help="bugfound CLI binary"
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="OpenAI-compatible base URL (default: BUGFOUND_BASE_URL or %s)" % DEFAULT_BASE_URL,
    )
    parser.add_argument(
        "--model",
        default=None,
        help="provider model name (required, or set BUGFOUND_MODEL)",
    )
    parser.add_argument("--runs", type=int, default=3, help="number of engage runs (1..%d)" % MAX_RUNS)
    parser.add_argument(
        "--max-cost-usd", type=float, default=1.0, help="cumulative cost ceiling in USD"
    )
    parser.add_argument(
        "--target-url",
        default=None,
        help="loopback target URL (default: local fixture on a free port)",
    )
    parser.add_argument("--brief", type=Path, default=DEFAULT_BRIEF, help="brief text file")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="metrics JSON output path")
    parser.add_argument(
        "--cost-per-1k-input",
        type=float,
        default=None,
        help="USD per 1k prompt tokens (default: %s env or 0.0)" % RATE_INPUT_ENV,
    )
    parser.add_argument(
        "--cost-per-1k-output",
        type=float,
        default=None,
        help="USD per 1k completion tokens (default: %s env or 0.0)" % RATE_OUTPUT_ENV,
    )
    parser.add_argument(
        "--self-test", action="store_true", help="offline fake-CLI validation; no network, no key"
    )
    return parser


def api_key_source(env: dict[str, str] | None = None) -> tuple[str, str] | None:
    """Return ``(env_var_name, key_value)`` using the documented precedence.

    The key is read from the environment only. It is never accepted as a CLI
    argument and the value is never included in metrics or logs.
    """
    env = os.environ if env is None else env
    for name in KEY_ENV_CANDIDATES:
        value = env.get(name, "")
        if value.strip():
            return name, value
    return None


def resolve_binary(binary: Path) -> Path:
    """Honour the documented default while tolerating the Windows .exe name."""
    if not binary.exists() and binary.suffix == "":
        candidate = binary.with_suffix(".exe")
        if candidate.exists():
            return candidate
    return binary


def toml_string(value: str) -> str:
    """JSON basic strings are valid TOML basic strings for these config values."""
    return json.dumps(str(value))


def write_config(
    path: Path,
    *,
    base_url: str,
    key_var: str,
    model: str,
    rate_in: float,
    rate_out: float,
) -> None:
    """Write a per-run config. The key appears only as ``env:VAR``."""
    path.write_text(
        "\n".join(
            [
                "# Generated by eval/live_readiness.py — live-provider readiness only.",
                "[llm]",
                "base_url = %s" % toml_string(base_url),
                "api_key = %s" % toml_string("env:" + key_var),
                "default_model = %s" % toml_string(model),
                "timeout_ms = 60000",
                "cost_per_1k_input = %r" % rate_in,
                "cost_per_1k_output = %r" % rate_out,
                "",
                "[agent]",
                'mode = "full_auto"',
                "max_steps = 12",
                "max_tool_calls = 24",
                "max_network_calls = 20",
                "auto_approve_all = false",
                "llm_planning = false",
                "",
                "[policy]",
                "max_steps_budget = 12",
                "max_tool_calls_budget = 24",
                "max_network_calls_budget = 20",
                "",
                "[network]",
                "allow_network_write = false",
                "allow_intrusive = false",
                'trusted_local_targets = ["127.0.0.1"]',
                "",
                "[scope]",
                'in_scope = ["127.0.0.1"]',
                'out_of_scope = ["example.com"]',
                "",
            ]
        ),
        encoding="utf-8",
    )


def write_brief(path: Path, source: Path, target_url: str, hook: str = "") -> None:
    """Copy the brief and point the agent at the loopback fixture explicitly."""
    text = source.read_text(encoding="utf-8")
    text += "\nAuthorized lab target for this run:\n- %s\n" % target_url
    if hook:
        text += "%s\n" % hook
    path.write_text(text, encoding="utf-8")


def redact(text: str, secrets: Sequence[str] = ()) -> str:
    """Remove known secrets and token-like shapes before writing logs."""
    out = text
    for secret in sorted((s for s in secrets if s and s.strip()), key=len, reverse=True):
        out = out.replace(secret, "[REDACTED]")
    for pattern in _SECRET_PATTERNS:
        out = pattern.sub("[REDACTED]", out)
    return out


def read_token_usage(db: Path) -> dict[str, Any]:
    """Aggregate every billing row in this fresh per-run database."""
    result: dict[str, Any] = {
        "rows": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cost_usd_recorded": 0.0,
    }
    if not db.exists():
        return result
    conn = sqlite3.connect(db)
    try:
        present = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='token_usage'"
        ).fetchone()
        if not present:
            return result
        rows = conn.execute(
            "SELECT prompt_tokens, completion_tokens, cost_usd FROM token_usage"
        ).fetchall()
    finally:
        conn.close()
    result["rows"] = len(rows)
    result["prompt_tokens"] = sum(int(row[0] or 0) for row in rows)
    result["completion_tokens"] = sum(int(row[1] or 0) for row in rows)
    result["cost_usd_recorded"] = round(sum(float(row[2] or 0.0) for row in rows), 9)
    return result


def compute_cost(prompt: int, completion: int, rate_in: float, rate_out: float) -> float:
    """Independent harness-side cost accounting from token counts + rates."""
    return round((prompt / 1000.0) * rate_in + (completion / 1000.0) * rate_out, 9)


def find_report(run_dir: Path) -> Path | None:
    matches = sorted(run_dir.glob("report*.md"))
    return matches[0] if matches else None


def subprocess_env(key_var: str, key_value: str, base_url: str, model: str) -> dict[str, str]:
    """Clean transport/OS env plus exactly the three live-provider variables.

    ``BUGFOUND_API_KEY`` is also set to the same value because the engage path
    reads that name directly for brief/profile extraction.
    """
    env = minimal_env()
    env.update(
        {
            key_var: key_value,
            "BUGFOUND_API_KEY": key_value,
            "BUGFOUND_BASE_URL": base_url,
            "BUGFOUND_MODEL": model,
        }
    )
    return env


def run_one(
    *,
    binary_prefix: Sequence[str],
    run_index: int,
    work_root: Path,
    base_url: str,
    model: str,
    key_var: str,
    key_value: str,
    rate_in: float,
    rate_out: float,
    target_url: str,
    brief: Path,
    brief_hook: str,
) -> dict[str, Any]:
    run_dir = work_root / ("run-%02d" % run_index)
    run_dir.mkdir(parents=True, exist_ok=True)
    db = run_dir / "engagement.db"
    config = run_dir / "bugfound.toml"
    briefing = run_dir / "brief.txt"

    write_config(config, base_url=base_url, key_var=key_var, model=model, rate_in=rate_in, rate_out=rate_out)
    write_brief(briefing, brief, target_url, brief_hook)

    command = list(binary_prefix) + [
        "--config", str(config),
        "engage",
        "--brief-file", str(briefing),
        "--cwd", str(run_dir),
        "--db", str(db),
    ]
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=RUN_TIMEOUT_S,
        env=subprocess_env(key_var, key_value, base_url, model),
    )
    secrets = (key_value,)
    (run_dir / "stdout.log").write_text(redact(completed.stdout, secrets), encoding="utf-8")
    (run_dir / "stderr.log").write_text(redact(completed.stderr, secrets), encoding="utf-8")

    usage = read_token_usage(db)
    cost = compute_cost(usage["prompt_tokens"], usage["completion_tokens"], rate_in, rate_out)
    report = find_report(run_dir)
    report_hash = hashlib.sha256(report.read_bytes()).hexdigest() if report else None

    probe_path = run_dir / "probe.json"
    probe = json.loads(probe_path.read_text(encoding="utf-8")) if probe_path.exists() else None

    return {
        "run": run_index,
        "returncode": completed.returncode,
        "passed": completed.returncode == 0 and report is not None and db.exists(),
        "db": str(db),
        "work_dir": str(run_dir),
        "token_usage_rows": usage["rows"],
        "prompt_tokens": usage["prompt_tokens"],
        "completion_tokens": usage["completion_tokens"],
        "total_tokens": usage["prompt_tokens"] + usage["completion_tokens"],
        "cost_usd_recorded": usage["cost_usd_recorded"],
        "cost_usd": cost,
        "report": str(report) if report else None,
        "report_sha256": report_hash,
        "stdout_log": str(run_dir / "stdout.log"),
        "stderr_log": str(run_dir / "stderr.log"),
        "probe": probe,
    }


def start_fixture(port: int) -> subprocess.Popen:
    process = subprocess.Popen(
        [sys.executable, str(FIXTURE_SERVER), "--port", str(port)], env=minimal_env()
    )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("loopback fixture server exited early")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return process
        except OSError:
            time.sleep(0.1)
    process.terminate()
    raise RuntimeError("loopback fixture server did not become ready")


def execute(
    *,
    binary_prefix: Sequence[str],
    base_url: str,
    model: str,
    runs: int,
    max_cost_usd: float,
    rate_in: float,
    rate_out: float,
    target_url: str,
    brief: Path,
    out: Path,
    key_var: str,
    key_value: str,
    work_root: Path,
    brief_hook: str = "",
    start_server: bool = True,
) -> dict[str, Any]:
    """Orchestrate all runs, enforce the ceiling and write metrics."""
    shutil.rmtree(work_root, ignore_errors=True)
    work_root.mkdir(parents=True, exist_ok=True)

    server: subprocess.Popen | None = None
    run_metrics: list[dict[str, Any]] = []
    cumulative = 0.0
    stopped_early = False
    stop_reason = ""
    try:
        if start_server:
            parsed_target = urlsplit(target_url)
            if parsed_target.hostname == "127.0.0.1" and parsed_target.port:
                server = start_fixture(parsed_target.port)
        for index in range(1, runs + 1):
            run = run_one(
                binary_prefix=binary_prefix,
                run_index=index,
                work_root=work_root,
                base_url=base_url,
                model=model,
                key_var=key_var,
                key_value=key_value,
                rate_in=rate_in,
                rate_out=rate_out,
                target_url=target_url,
                brief=brief,
                brief_hook=brief_hook,
            )
            cumulative = round(cumulative + run["cost_usd"], 9)
            run["cumulative_cost_usd"] = cumulative
            run_metrics.append(run)
            if cumulative > max_cost_usd:
                stopped_early = True
                stop_reason = "cumulative cost %.6f USD exceeded ceiling %.6f USD" % (
                    cumulative,
                    max_cost_usd,
                )
                break
            if not run["passed"]:
                stopped_early = True
                stop_reason = "run %d failed (returncode=%d, report=%s)" % (
                    index,
                    run["returncode"],
                    run["report"],
                )
                break
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()

    passed = not stopped_early and len(run_metrics) == runs and all(r["passed"] for r in run_metrics)
    metrics: dict[str, Any] = {
        "label": "live-provider readiness — not an effectiveness claim",
        "generated_at": now_iso(),
        "config": {
            "binary": " ".join(binary_prefix),
            "base_url": base_url,
            "model": model,
            "runs_requested": runs,
            "runs_completed": len(run_metrics),
            "max_cost_usd": max_cost_usd,
            "cost_per_1k_input": rate_in,
            "cost_per_1k_output": rate_out,
            "target_url": target_url,
            "brief": str(brief),
            "key_env_var": key_var,
            "key_value_from_env": True,
            "key_value_logged": False,
        },
        "cost_basis": (
            "cost_usd is computed here from token_usage prompt/completion counts and "
            "the [llm] rates; the engage path builds its runner with default 0.0 rates, "
            "so cost_usd_recorded in the DB is 0."
        ),
        "runs": run_metrics,
        "cumulative_cost_usd": cumulative,
        "stopped_early": stopped_early,
        "stop_reason": stop_reason,
        "passed": passed,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metrics


def _fake_cli_source() -> str:
    """A fake CLI used by --self-test. No network, no real provider key."""
    return r'''#!/usr/bin/env python3
"""Offline fake bugfound CLI for live_readiness --self-test."""
import argparse, hashlib, json, os, sqlite3, sys
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("--config")
p.add_argument("command")
p.add_argument("--brief-file")
p.add_argument("--cwd")
p.add_argument("--db")
a = p.parse_args()
assert a.command == "engage", a.command

config = Path(a.config).read_text(encoding="utf-8")
brief = Path(a.brief_file).read_text(encoding="utf-8")
cwd = Path(a.cwd)
db = Path(a.db)
mode = "fail" if "FAKE_CLI_MODE=fail" in brief else (
    "no_report" if "FAKE_CLI_MODE=no_report" in brief else "ok")

key_value = os.environ.get("BUGFOUND_LIVE_API_KEY") or os.environ.get("BUGFOUND_API_KEY") or ""
probe = {
    "config_uses_env_ref": 'api_key = "env:BUGFOUND_LIVE_API_KEY"' in config
                           or 'api_key = "env:BUGFOUND_API_KEY"' in config,
    "key_sha256": hashlib.sha256(key_value.encode("utf-8")).hexdigest(),
    "base_url": os.environ.get("BUGFOUND_BASE_URL", ""),
    "model": os.environ.get("BUGFOUND_MODEL", ""),
    "mode": mode,
}
(cwd / "probe.json").write_text(json.dumps(probe), encoding="utf-8")

# Deliberately echo the full key: proves the harness redacts chatty CLIs.
print("fake CLI: token echo " + key_value)

conn = sqlite3.connect(db)
conn.execute("CREATE TABLE token_usage(id TEXT PRIMARY KEY, session_id TEXT, "
             "prompt_tokens INTEGER, completion_tokens INTEGER, cost_usd REAL, created_at TEXT)")
for i in range(2):
    conn.execute("INSERT INTO token_usage VALUES(?,?,?,?,?,?)",
                 ("u%d" % i, "session", 1000, 200, 0.0, ""))
conn.commit()
conn.close()

if mode == "fail":
    sys.exit(3)
if mode == "ok":
    (cwd / "report-selftest.md").write_text("# Fake report\n\nself-test only\n", encoding="utf-8")
sys.exit(0)
'''


def self_test() -> int:
    """Validate argument/env handling and cost accounting with a fake CLI."""
    fake_key = "sk-selftest-AaBbCc1234567890"
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)

        # 1. Parser: model and base URL fall back to the environment.
        os.environ["BUGFOUND_MODEL"] = "env-model"
        os.environ["BUGFOUND_BASE_URL"] = "https://env.example/v1"
        parsed = build_parser().parse_args(["--runs", "3"])
        assert parsed.model is None and parsed.base_url is None
        model = parsed.model or os.environ["BUGFOUND_MODEL"]
        base_url = parsed.base_url or os.environ["BUGFOUND_BASE_URL"]
        assert model == "env-model" and base_url == "https://env.example/v1"

        # 2. Key source precedence and env-only rule (never a CLI arg).
        os.environ["BUGFOUND_LIVE_API_KEY"] = fake_key
        os.environ["BUGFOUND_API_KEY"] = "must-not-win"
        assert api_key_source() == ("BUGFOUND_LIVE_API_KEY", fake_key)
        assert "api_key" not in [a.option_strings[0] for a in build_parser()._actions if a.option_strings]
        del os.environ["BUGFOUND_LIVE_API_KEY"]
        assert api_key_source() == ("BUGFOUND_API_KEY", "must-not-win")
        os.environ["BUGFOUND_LIVE_API_KEY"] = fake_key

        # 3. Redaction removes the key and token-like shapes.
        redacted = redact("key=%s bearer abcdefghijklmnop1234" % fake_key, (fake_key,))
        assert fake_key not in redacted and "abcdefghijklmnop1234" not in redacted
        assert "[REDACTED]" in redacted

        # 4. Config and brief generation.
        cfg = root / "bugfound.toml"
        write_config(
            cfg, base_url=base_url, key_var="BUGFOUND_LIVE_API_KEY",
            model=model, rate_in=0.15, rate_out=0.60,
        )
        cfg_text = cfg.read_text(encoding="utf-8")
        assert 'api_key = "env:BUGFOUND_LIVE_API_KEY"' in cfg_text
        assert fake_key not in cfg_text
        for required in (
            'trusted_local_targets = ["127.0.0.1"]', 'in_scope = ["127.0.0.1"]',
            "cost_per_1k_input = 0.15", "cost_per_1k_output = 0.6",
        ):
            assert required in cfg_text, required

        # 5. Direct cost accounting: 2 rows of 1000/200 tokens at 0.15/0.60.
        db = root / "synthetic.db"
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE token_usage(prompt_tokens INTEGER, completion_tokens INTEGER, cost_usd REAL)")
        conn.executemany("INSERT INTO token_usage VALUES(?,?,?)", [(1000, 200, 0.0), (1000, 200, 0.0)])
        conn.commit()
        conn.close()
        usage = read_token_usage(db)
        assert usage["prompt_tokens"] == 2000 and usage["completion_tokens"] == 400
        assert compute_cost(usage["prompt_tokens"], usage["completion_tokens"], 0.15, 0.60) == 0.54

        # 6. End-to-end with the fake CLI: success, env probing, redaction.
        script = root / "fake_cli.py"
        script.write_text(_fake_cli_source(), encoding="utf-8")
        brief = root / "brief.txt"
        brief.write_text("Authorized local lab\n- 127.0.0.1\n", encoding="utf-8")
        prefix = [sys.executable, str(script)]
        metrics = execute(
            binary_prefix=prefix, base_url=base_url, model=model, runs=2,
            max_cost_usd=2.0, rate_in=0.15, rate_out=0.60,
            target_url="http://127.0.0.1:9/?q=probe", brief=brief,
            out=root / "metrics.json", key_var="BUGFOUND_LIVE_API_KEY", key_value=fake_key,
            work_root=root / "work-ok", start_server=False,
        )
        assert metrics["passed"] is True, metrics["stop_reason"]
        assert len(metrics["runs"]) == 2
        assert metrics["runs"][0]["cost_usd"] == 0.54
        assert metrics["runs"][1]["cumulative_cost_usd"] == 1.08
        probe = metrics["runs"][0]["probe"]
        assert probe["config_uses_env_ref"] is True
        assert probe["key_sha256"] == hashlib.sha256(fake_key.encode("utf-8")).hexdigest()
        assert probe["base_url"] == base_url and probe["model"] == model
        assert fake_key not in (root / "metrics.json").read_text(encoding="utf-8")
        logs = (root / "work-ok" / "run-01" / "stdout.log").read_text(encoding="utf-8")
        assert fake_key not in logs and "[REDACTED]" in logs

        # 7. Ceiling: 0.54 on run 1 already exceeds a 0.50 ceiling -> early stop.
        capped = execute(
            binary_prefix=prefix, base_url=base_url, model=model, runs=3,
            max_cost_usd=0.50, rate_in=0.15, rate_out=0.60,
            target_url="http://127.0.0.1:9/?q=probe", brief=brief,
            out=root / "metrics-capped.json", key_var="BUGFOUND_LIVE_API_KEY", key_value=fake_key,
            work_root=root / "work-cap", start_server=False,
        )
        assert capped["stopped_early"] is True and capped["passed"] is False
        assert len(capped["runs"]) == 1 and "cumulative cost" in capped["stop_reason"]

        # 8. Failure modes: non-zero exit and a missing report are not green.
        for mode in ("fail", "no_report"):
            failed = execute(
                binary_prefix=prefix, base_url=base_url, model=model, runs=1,
                max_cost_usd=1.0, rate_in=0.15, rate_out=0.60,
                target_url="http://127.0.0.1:9/?q=probe", brief=brief,
                out=root / ("metrics-%s.json" % mode),
                key_var="BUGFOUND_LIVE_API_KEY", key_value=fake_key,
                work_root=root / ("work-" + mode), start_server=False,
                brief_hook="FAKE_CLI_MODE=%s" % mode,
            )
            assert failed["passed"] is False and failed["stopped_early"] is True
            assert failed["runs"][0]["passed"] is False

    print("live_readiness self-test: ok")
    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.self_test:
        return self_test()

    if not 1 <= args.runs <= MAX_RUNS:
        parser.error("--runs must be between 1 and %d" % MAX_RUNS)
    if args.max_cost_usd <= 0:
        parser.error("--max-cost-usd must be > 0")

    source = api_key_source()
    if source is None:
        parser.error(
            "live API key required via %s (never pass it on the command line)"
            % " or ".join(KEY_ENV_CANDIDATES)
        )
    key_var, key_value = source
    model = args.model or os.environ.get("BUGFOUND_MODEL", "").strip()
    if not model:
        parser.error("--model is required (or set BUGFOUND_MODEL)")
    base_url = args.base_url or os.environ.get("BUGFOUND_BASE_URL", "").strip() or DEFAULT_BASE_URL

    rate_in = (
        args.cost_per_1k_input
        if args.cost_per_1k_input is not None
        else float(os.environ.get(RATE_INPUT_ENV, "0.0"))
    )
    rate_out = (
        args.cost_per_1k_output
        if args.cost_per_1k_output is not None
        else float(os.environ.get(RATE_OUTPUT_ENV, "0.0"))
    )

    binary = resolve_binary(args.binary)
    if not binary.exists():
        parser.error("binary not found: %s" % binary)
    if not args.brief.exists():
        parser.error("brief not found: %s" % args.brief)

    port = free_port()
    target_url = args.target_url or "http://127.0.0.1:%d/?q=probe" % port
    work_root = args.out.parent / "work"

    metrics = execute(
        binary_prefix=[str(binary)],
        base_url=base_url,
        model=model,
        runs=args.runs,
        max_cost_usd=args.max_cost_usd,
        rate_in=rate_in,
        rate_out=rate_out,
        target_url=target_url,
        brief=args.brief,
        out=args.out,
        key_var=key_var,
        key_value=key_value,
        work_root=work_root,
    )
    print(
        json.dumps(
            {
                "metrics": str(args.out),
                "passed": metrics["passed"],
                "runs_completed": metrics["config"]["runs_completed"],
                "cumulative_cost_usd": metrics["cumulative_cost_usd"],
                "stop_reason": metrics["stop_reason"],
                "key_env_var": key_var,
            },
            indent=2,
        )
    )
    return 0 if metrics["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
