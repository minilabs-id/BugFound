# ADR-010: desktop app is the single entry point

## Status

Accepted (2026-12-06). Supersedes the interface portion of ADR-009.

## Context

The repository shipped two desktop surfaces and a CLI:

- `crates/bugfound-desktop` — the legacy egui/eframe shell, launched by
  `start-desktop.bat`;
- `crates/bugfound-app` + `frontend/` — the Tauri 2 + React shell that produces
  the installer attached to a release;
- `crates/bugfound-cli` — a 25-subcommand automation interface with its own
  Dockerfile and Compose deployment.

ADR-009 planned to retire egui "at parity" while keeping the CLI first-class.
In practice that left three surfaces to build, test and document, with two
different UIs (immediate-mode Rust vs. a webview), two config/database
locations, and duplicate command implementations. Every gate had to be proven
twice, and the evaluation labs only exercised the CLI, so the surface users
actually run was the least tested one.

## Decision

1. `crates/bugfound-app` + `frontend/` is the only user-facing interface. It is
   the only artefact we build, package and publish.
2. `crates/bugfound-desktop` and `start-desktop.bat` are deleted. The shared
   runtime stays in `crates/bugfound-desktop-core`, which is where state,
   config, projections and the run/approval/steer commands live.
3. `crates/bugfound-cli`, its Dockerfile, `docker-compose.yml`, `.dockerignore`
   and the CLI-driven evaluation drivers are deleted. Anything an operator needs
   from the CLI (sessions, findings, report, approvals, live runs) is a command
   in the desktop app.
4. The developer loop is `dev.bat` → `tauri dev`: Vite HMR for the frontend and
   an automatic Rust rebuild/relaunch. No install/uninstall cycle is needed to
   test a change.
5. Packaging stays draft-only (`release.yml`) until Windows code signing and
   macOS notarization exist.

## Consequences

- One config path (`bugfound.toml` in `%APPDATA%\BugFound`, falling back to the
  current directory) and one database (`%LOCALAPPDATA%\BugFound\bugfound.db`).
- Automation that used the CLI must go through the desktop commands. The
  support binaries `bugfound-proxy` and `bugfound-collaborator` remain: they are
  helper services used by tools, not user interfaces.
- Headless scoring still works: `eval/score.py` and `eval/export_trace.py` read
  the store and the rendered report, not a CLI binary.
- The historical CLI behaviour documented in `docs/architecture/*`, `docs/V3_STATUS.md`
  and `docs/evaluation.md` describes a surface that no longer exists; treat those
  files as records of the audit period, not as operator instructions.
