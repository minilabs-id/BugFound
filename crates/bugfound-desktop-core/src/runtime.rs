//! V3 Phase P6+ — operator runtime commands for the Tauri shell.
//!
//! Reuses the proven core APIs (`run_goal_stream`, `chat_turn`, `steer`,
//! `request_stop`, `resume_session`) instead of duplicating the harness. All
//! events travel through a plain `mpsc` channel; the Tauri layer bridges them
//! to an ordered `tauri::ipc::Channel`.

use crate::config::{resolve_api_key, AppConfig};
use bugfound_core::execution::ExecutionCoordinator;
use bugfound_core::{build_policy_config, request_stop, AgentConfig, Runner};
use bugfound_llm::{Llm, LlmClient, LlmConfig};
use bugfound_policy::{Mode, PolicyConfig};
use bugfound_store::Store;
use serde::Serialize;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

// E4 note (revisited): approvals are pushed as `ApprovalRequired` events by
// a watcher thread in the worker (see `spawn_approval_watcher`) so the UI
// reacts immediately instead of waiting for its 1.5s poll; the poll remains
// as a fallback/refresh path.
#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum RuntimeEvent {
    Started {
        session_id: String,
    },
    Delta {
        session_id: String,
        text: String,
    },
    Finished {
        session_id: String,
        text: String,
    },
    Error {
        text: String,
    },
    Status {
        state: String,
    },
    /// Short, already-redacted live activity label for the turn status slot.
    Activity {
        label: String,
    },
    /// One supervised tool call in an engagement, for the timeline step rows.
    /// `detail` is already redacted by the caller.
    ToolAction {
        tool: String,
        target: Option<String>,
        ok: bool,
        detail: String,
    },
    /// A tool call was parked waiting for an operator decision (pushed by the
    /// approval watcher; the UI poll remains as fallback).
    ApprovalRequired {
        session_id: String,
        approval_id: String,
    },
}

enum RuntimeCommand {
    Chat {
        config: AppConfig,
        text: String,
        events: mpsc::Sender<RuntimeEvent>,
    },
    ChatSend {
        config: AppConfig,
        session: String,
        text: String,
        events: mpsc::Sender<RuntimeEvent>,
    },
    Approval {
        config: AppConfig,
        session: String,
        decision: String,
        events: mpsc::Sender<RuntimeEvent>,
        approval_id: Option<String>,
    },
    EngagementStart {
        config: AppConfig,
        url: String,
        cwd: String,
        events: mpsc::Sender<RuntimeEvent>,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub active_session: Option<String>,
    pub busy: bool,
}

#[derive(Clone)]
pub struct RuntimeHandle {
    commands: mpsc::Sender<RuntimeCommand>,
    store: Store,
    /// On-disk DB location, when one exists. Engagement aborts must reopen the
    /// same file rather than an unrelated (possibly in-memory) connection.
    db_path: Option<PathBuf>,
    active: Arc<Mutex<Option<String>>>,
    busy: Arc<Mutex<bool>>,
    /// Last event sink. Synchronous control commands (`steer`) have no channel
    /// of their own, so failures are reported to the most recent UI sink.
    last_events: Arc<Mutex<Option<mpsc::Sender<RuntimeEvent>>>>,
}

impl RuntimeHandle {
    pub fn new(store: Store) -> Self {
        let (handle, receiver) = Self::new_with_receiver(store);
        handle.spawn_worker(receiver);
        handle
    }

    /// Split construction from worker startup so tests can inspect the queued
    /// command without racing the worker thread.
    fn new_with_receiver(store: Store) -> (Self, mpsc::Receiver<RuntimeCommand>) {
        let (commands, receiver) = mpsc::channel::<RuntimeCommand>();
        let handle = Self {
            commands,
            store,
            db_path: None,
            active: Arc::new(Mutex::new(None::<String>)),
            busy: Arc::new(Mutex::new(false)),
            last_events: Arc::new(Mutex::new(None)),
        };
        (handle, receiver)
    }

    /// Bind the on-disk DB location so `stop` can abort engagements durably.
    pub fn with_db_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.db_path = Some(path.into());
        self
    }

    fn spawn_worker(&self, receiver: mpsc::Receiver<RuntimeCommand>) {
        let store = self.store.clone();
        let worker_active = self.active.clone();
        let worker_busy = self.busy.clone();
        std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(_) => return,
            };
            for command in receiver {
                match command {
                    RuntimeCommand::Chat {
                        config,
                        text,
                        events,
                    } => {
                        set_busy(&worker_busy, true);
                        let (delta_tx, delta_rx) = tokio::sync::mpsc::unbounded_channel();
                        let (session_tx, mut session_rx) =
                            tokio::sync::mpsc::unbounded_channel::<String>();
                        // T6: forward the prepared session id as Started before
                        // any delta, so the UI binds the stream correctly.
                        let started_events = events.clone();
                        let watcher_active = worker_active.clone();
                        let started_forwarder = std::thread::spawn(move || {
                            if let Some(session_id) = session_rx.blocking_recv() {
                                set_active(&watcher_active, Some(session_id.clone()));
                                let _ = started_events.send(RuntimeEvent::Started { session_id });
                            }
                        });
                        let approval_watcher = spawn_approval_watcher(
                            store.clone(),
                            events.clone(),
                            worker_active.clone(),
                            worker_busy.clone(),
                        );
                        let forwarder = forward_deltas(delta_rx, &events, String::new());
                        let activity_events = events.clone();
                        // NOTE: `runtime.block_on` must stay in this scope but no
                        // guard of `active`/`busy` may be held across it, and no
                        // re-lock of `active` may happen inside it: the watcher
                        // thread holds `busy` while it polls `active`. Selecting
                        // the session after the turn therefore happens after the
                        // join, never inside the blocking section.
                        let outcome = runtime.block_on(async {
                            let runner = build_runner(&store, &config, None)?.with_activity_sink(
                                move |label| {
                                    let _ = activity_events.send(RuntimeEvent::Activity { label });
                                },
                            );
                            let text = runner
                                .run_goal_stream_reported(&text, Some(delta_tx), Some(session_tx))
                                .await?;
                            Ok(text)
                        });
                        let outcome =
                            outcome.map(|text| (newest_session(&store).unwrap_or_default(), text));
                        emit_terminal(forwarder, &events, outcome);
                        let _ = started_forwarder.join();
                        set_busy(&worker_busy, false);
                        let _ = approval_watcher.join();
                    }
                    RuntimeCommand::ChatSend {
                        config,
                        session,
                        text,
                        events,
                    } => {
                        set_busy(&worker_busy, true);
                        // T6: the session is known up front on these paths.
                        let _ = events.send(RuntimeEvent::Started {
                            session_id: session.clone(),
                        });
                        let approval_watcher = spawn_approval_watcher(
                            store.clone(),
                            events.clone(),
                            worker_active.clone(),
                            worker_busy.clone(),
                        );
                        let (delta_tx, delta_rx) = tokio::sync::mpsc::unbounded_channel();
                        let forwarder = forward_deltas(delta_rx, &events, session.clone());
                        let activity_events = events.clone();
                        let outcome = runtime.block_on(async {
                            let runner = build_runner(&store, &config, Some(&session))?
                                .with_activity_sink(move |label| {
                                    let _ = activity_events.send(RuntimeEvent::Activity { label });
                                });
                            let text = runner.chat_turn(&session, &text, Some(delta_tx)).await?;
                            Ok((session.clone(), text))
                        });
                        emit_terminal(forwarder, &events, outcome);
                        set_busy(&worker_busy, false);
                        let _ = approval_watcher.join();
                    }
                    RuntimeCommand::Approval {
                        config,
                        session,
                        decision,
                        events,
                        approval_id,
                    } => {
                        // E22: an approval runs a resumed turn, so busy must stay
                        // true until that turn reaches a terminal event.
                        set_busy(&worker_busy, true);
                        let _ = events.send(RuntimeEvent::Started {
                            session_id: session.clone(),
                        });
                        let approval_watcher = spawn_approval_watcher(
                            store.clone(),
                            events.clone(),
                            worker_active.clone(),
                            worker_busy.clone(),
                        );
                        let (delta_tx, delta_rx) = tokio::sync::mpsc::unbounded_channel();
                        let forwarder = forward_deltas(delta_rx, &events, session.clone());
                        let activity_events = events.clone();
                        let outcome = runtime.block_on(async {
                            let runner = build_runner(&store, &config, Some(&session))?
                                .with_activity_sink(move |label| {
                                    let _ = activity_events.send(RuntimeEvent::Activity { label });
                                });
                            let text = runner
                                .resume_session_for_approval(
                                    &session,
                                    &decision,
                                    approval_id.as_deref(),
                                )
                                .await?;
                            Ok((session.clone(), text))
                        });
                        // `resume_session` has no delta sink yet; holding the
                        // sender until here keeps the forwarder ordered.
                        drop(delta_tx);
                        emit_terminal(forwarder, &events, outcome);
                        set_busy(&worker_busy, false);
                        let _ = approval_watcher.join();
                    }
                    RuntimeCommand::EngagementStart {
                        config,
                        url,
                        cwd,
                        events,
                    } => {
                        set_busy(&worker_busy, true);
                        // P1: fail-closed loopback tools need an explicit trust entry.
                        if let Some(warning) =
                            crate::config::loopback_trusted_targets_warning(&config)
                        {
                            let _ = events.send(RuntimeEvent::Status {
                                state: format!("warning: {warning}"),
                            });
                        }
                        let options = match engagement_options(&config) {
                            Ok(options) => options,
                            Err(error) => {
                                let _ = events.send(RuntimeEvent::Error {
                                    text: redact_error(&error),
                                });
                                set_busy(&worker_busy, false);
                                continue;
                            }
                        };
                        let (bridge_tx, bridge_rx) =
                            mpsc::channel::<bugfound_engagement::EngagementEvent>();
                        let forward_events = events.clone();
                        let terminal_sent = Arc::new(AtomicBool::new(false));
                        let bridge_terminal = terminal_sent.clone();
                        let bridge = std::thread::spawn(move || {
                            while let Ok(event) = bridge_rx.recv() {
                                let mapped = match event {
                                    bugfound_engagement::EngagementEvent::Started {
                                        engagement_id,
                                    } => Some(RuntimeEvent::Started {
                                        session_id: engagement_id,
                                    }),
                                    bugfound_engagement::EngagementEvent::Finished { summary } => {
                                        bridge_terminal.store(true, Ordering::SeqCst);
                                        Some(RuntimeEvent::Finished {
                                            session_id: String::new(),
                                            text: bugfound_store::redact(&summary),
                                        })
                                    }
                                    bugfound_engagement::EngagementEvent::Error { message } => {
                                        Some(RuntimeEvent::Error {
                                            text: bugfound_store::redact(&message),
                                        })
                                    }
                                    bugfound_engagement::EngagementEvent::Finding {
                                        id: _,
                                        title,
                                        severity,
                                    } => Some(RuntimeEvent::Status {
                                        state: format!(
                                            "finding [{severity}] {}",
                                            bugfound_store::redact(&title)
                                        ),
                                    }),
                                    bugfound_engagement::EngagementEvent::Action {
                                        tool,
                                        target,
                                        ok,
                                        detail,
                                    } => Some(RuntimeEvent::ToolAction {
                                        tool: bugfound_store::redact(&tool),
                                        target: target.as_deref().map(bugfound_store::redact),
                                        ok,
                                        detail: bugfound_store::redact(&detail),
                                    }),
                                    _ => None,
                                };
                                if let Some(mapped) = mapped {
                                    let _ = forward_events.send(mapped);
                                }
                            }
                        });
                        // E19: the webview must not choose the tool workspace.
                        let workspace = match confined_workspace(&workspace_root(&config), &cwd) {
                            Ok(path) => path,
                            Err(error) => {
                                drop(bridge_tx);
                                let _ = bridge.join();
                                let _ = events.send(RuntimeEvent::Error {
                                    text: redact_error(&error),
                                });
                                set_busy(&worker_busy, false);
                                continue;
                            }
                        };
                        // T5: engagements must open the same DB the main store
                        // resolved at startup — never the raw config string,
                        // which can silently diverge (cwd-relative vs
                        // per-user data dir) and orphan findings/aborts.
                        let db_path = crate::config::resolve_db_path(&config.storage.path);
                        let result = bugfound_engagement::engage_with_options_and_loop(
                            &url,
                            &workspace,
                            &db_path,
                            options,
                            crate::config::roe_options(&config),
                            crate::config::loop_options(&config),
                            bridge_tx,
                        );
                        // E3: the bridge is drained before any terminal event.
                        let _ = bridge.join();
                        if let Err(error) = result {
                            if !terminal_sent.load(Ordering::SeqCst) {
                                let _ = events.send(RuntimeEvent::Error {
                                    text: redact_error(&error),
                                });
                            }
                        }
                        set_busy(&worker_busy, false);
                    }
                }
            }
        });
    }

    pub fn status(&self) -> RuntimeStatus {
        RuntimeStatus {
            active_session: self.active.lock().ok().and_then(|value| value.clone()),
            busy: *self.busy.lock().unwrap_or_else(|error| error.into_inner()),
        }
    }

    pub fn chat(&self, config: AppConfig, text: String, events: mpsc::Sender<RuntimeEvent>) {
        self.remember_events(&events);
        if self
            .commands
            .send(RuntimeCommand::Chat {
                config,
                text,
                events,
            })
            .is_err()
        {
            self.emit_control_error(&anyhow::anyhow!("runtime worker is unavailable"));
        }
    }

    pub fn chat_send(
        &self,
        config: AppConfig,
        session: String,
        text: String,
        events: mpsc::Sender<RuntimeEvent>,
    ) {
        self.remember_events(&events);
        if self
            .commands
            .send(RuntimeCommand::ChatSend {
                config,
                session,
                text,
                events,
            })
            .is_err()
        {
            self.emit_control_error(&anyhow::anyhow!("runtime worker is unavailable"));
        }
    }

    /// E2: a durable steer needs no LLM or API key, so it bypasses the worker
    /// entirely and writes straight to the session's store.
    pub fn steer(&self, session: String, text: String) {
        if let Err(error) = bugfound_core::steer(&self.store, &session, &text) {
            self.emit_control_error(&error);
        }
    }

    /// E1: stop is synchronous. Set the durable flag and wake in-process
    /// waiters, but leave `busy` truthful: the turn is still in flight.
    pub fn stop(&self, session: String) {
        request_stop(&self.store, &session);
        let _ = ExecutionCoordinator::global().interrupt(&session);
        if let Some(db_path) = &self.db_path {
            if self.store.get_engagement(&session).ok().flatten().is_some() {
                let _ = bugfound_engagement::abort_at(db_path, &session);
            }
        }
    }

    pub fn pause(&self, session: &str) {
        request_stop(&self.store, session);
        if let Some(db_path) = &self.db_path {
            if self.store.get_engagement(session).ok().flatten().is_some() {
                let _ = bugfound_engagement::pause_at(db_path, session);
            }
        }
    }

    pub fn resume(&self, session: &str) {
        let _ = self
            .store
            .clear_session_flag(session, bugfound_core::STOP_REQUESTED_FLAG);
        if let Some(db_path) = &self.db_path {
            if self.store.get_engagement(session).ok().flatten().is_some() {
                let _ = bugfound_engagement::resume_at(db_path, session);
            }
        }
    }

    pub fn decide(
        &self,
        config: AppConfig,
        session: String,
        decision: String,
        events: mpsc::Sender<RuntimeEvent>,
        approval_id: Option<String>,
    ) {
        // E22: the worker runs a resumed turn with deltas, so `busy` must be
        // visible to the UI before the command is queued.
        set_busy(&self.busy, true);
        self.remember_events(&events);
        if self
            .commands
            .send(RuntimeCommand::Approval {
                config,
                session,
                decision,
                events,
                approval_id,
            })
            .is_err()
        {
            set_busy(&self.busy, false);
            self.emit_control_error(&anyhow::anyhow!("runtime worker is unavailable"));
        }
    }

    pub fn engagement_start(
        &self,
        config: AppConfig,
        url: String,
        cwd: String,
        events: mpsc::Sender<RuntimeEvent>,
    ) {
        self.remember_events(&events);
        if self
            .commands
            .send(RuntimeCommand::EngagementStart {
                config,
                url,
                cwd,
                events,
            })
            .is_err()
        {
            self.emit_control_error(&anyhow::anyhow!("runtime worker is unavailable"));
        }
    }

    fn remember_events(&self, events: &mpsc::Sender<RuntimeEvent>) {
        if let Ok(mut guard) = self.last_events.lock() {
            *guard = Some(events.clone());
        }
    }

    fn emit_control_error(&self, error: &anyhow::Error) {
        let text = redact_error(error);
        let delivered = match self.last_events.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(events) => events
                    .send(RuntimeEvent::Error { text: text.clone() })
                    .is_ok(),
                None => false,
            },
            Err(_) => false,
        };
        if !delivered {
            eprintln!("bugfound runtime control error: {text}");
        }
    }
}

/// E19: the workspace is operator configuration, never a webview choice.
fn workspace_root(config: &AppConfig) -> PathBuf {
    let configured = config.workspace();
    if configured.is_empty() {
        PathBuf::from(".")
    } else {
        PathBuf::from(configured)
    }
}

fn canonical_or_normalized(path: &Path) -> PathBuf {
    if let Ok(canonical) = path.canonicalize() {
        return canonical;
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Confine a webview-supplied directory to the configured workspace. Both
/// sides are canonicalized when possible so symlinks cannot escape the root.
fn confined_workspace(root: &Path, candidate: &str) -> anyhow::Result<PathBuf> {
    let root = canonical_or_normalized(root);
    let raw = PathBuf::from(candidate);
    let joined = if raw.is_absolute() {
        raw
    } else {
        root.join(raw)
    };
    let resolved = canonical_or_normalized(&joined);
    if resolved.starts_with(&root) {
        Ok(resolved)
    } else {
        anyhow::bail!("workspace path escapes the configured root: {candidate}")
    }
}

/// E19: options carry no host paths; the workspace itself is taken from
/// config via [`workspace_root`] and confined before it reaches the engine.
fn engagement_options(
    config: &AppConfig,
) -> anyhow::Result<bugfound_engagement::EngagementOptions> {
    let budgets = config.effective_budgets();
    // P0 parity: the engagement owns a config-only LLM client; never an
    // environment-only key or an implicit offline provider.
    let llm_config = LlmConfig {
        base_url: config.llm.base_url.clone(),
        api_key: resolve_api_key(&config.llm.api_key)?,
        default_model: config
            .llm
            .default_model
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        fallback_models: config.llm.fallback_models.clone(),
        timeout_ms: config.llm.timeout_ms,
    };
    Ok(bugfound_engagement::EngagementOptions {
        mode: crate::config::parse_mode(&config.agent.mode).unwrap_or(Mode::Ask),
        max_steps: budgets.max_steps,
        max_tool_calls: budgets.max_tool_calls,
        max_network_calls: budgets.max_network_calls,
        requests_per_minute: budgets.requests_per_minute,
        max_estimated_tokens: budgets.max_tokens,
        allow_network_write: config.network.allow_network_write,
        allow_intrusive: config.network.allow_intrusive,
        auto_approve_all: config.agent.auto_approve_all,
        oob_endpoint: config.oob.endpoint.clone(),
        oob_admin_token: config.oob.admin_token(),
        resume_from_checkpoint: config.agent.resume_from_checkpoint,
        trusted_local_targets: config.network.trusted_local_targets.clone(),
        external_commands: config.external_tools.commands.clone(),
        llm_config: Some(llm_config),
    })
}

fn set_busy(flag: &Arc<Mutex<bool>>, value: bool) {
    if let Ok(mut guard) = flag.lock() {
        *guard = value;
    }
}

fn set_active(flag: &Arc<Mutex<Option<String>>>, value: Option<String>) {
    if let Ok(mut guard) = flag.lock() {
        *guard = value;
    }
}

fn newest_session(store: &Store) -> Option<String> {
    store.list_sessions(1).ok()?.first().map(|s| s.id.clone())
}

fn redact_error(error: &anyhow::Error) -> String {
    bugfound_store::redact(&format!("{error:#}"))
}

/// E3: drain the delta forwarder before emitting a terminal event so no delta
/// can ever arrive after `Finished`/`Error`.
fn emit_terminal(
    forwarder: std::thread::JoinHandle<()>,
    events: &mpsc::Sender<RuntimeEvent>,
    outcome: anyhow::Result<(String, String)>,
) {
    let _ = forwarder.join();
    match outcome {
        Ok((session_id, text)) => {
            let _ = events.send(RuntimeEvent::Finished {
                session_id,
                text: bugfound_store::redact(&text),
            });
        }
        Err(error) => {
            let _ = events.send(RuntimeEvent::Error {
                text: redact_error(&error),
            });
        }
    }
}

/// Number of trailing characters held back for re-redaction (E5).
const REDACT_CARRY: usize = 128;

fn split_tail(text: &str, keep: usize) -> (&str, &str) {
    let total = text.chars().count();
    if total <= keep {
        return ("", text);
    }
    let byte = text
        .char_indices()
        .nth(total - keep)
        .map(|(index, _)| index)
        .unwrap_or(text.len());
    text.split_at(byte)
}

/// Push `ApprovalRequired` as soon as a pending approval appears for the
/// active session, instead of leaving the UI to discover it on its 1.5s poll.
/// Runs while the worker is busy; exits when busy clears (command end) or the
/// event sink closes. Each approval id is emitted once per command.
fn spawn_approval_watcher(
    store: Store,
    events: mpsc::Sender<RuntimeEvent>,
    active: Arc<Mutex<Option<String>>>,
    busy: Arc<Mutex<bool>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        loop {
            let is_busy = busy.lock().map(|guard| *guard).unwrap_or(false);
            if !is_busy {
                return;
            }
            let session_id = active.lock().ok().and_then(|guard| guard.clone());
            if let Some(session_id) = session_id {
                if let Ok(pending) = store.list_pending_approvals(&session_id) {
                    for approval in pending {
                        if seen.insert(approval.id.clone()) {
                            let sent = events.send(RuntimeEvent::ApprovalRequired {
                                session_id: session_id.clone(),
                                approval_id: approval.id.clone(),
                            });
                            if sent.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    })
}

/// Stream redacted deltas with a carry window. A secret split across two SSE
/// chunks is only ever redacted on the *combined* text, and the unreleased tail
/// is flushed (re-redacted) when the source closes.
fn forward_deltas(
    mut source: tokio::sync::mpsc::UnboundedReceiver<String>,
    events: &mpsc::Sender<RuntimeEvent>,
    session: String,
) -> std::thread::JoinHandle<()> {
    let events = events.clone();
    std::thread::spawn(move || {
        let mut carry = String::new();
        while let Some(chunk) = source.blocking_recv() {
            let mut combined = carry;
            combined.push_str(&chunk);
            let redacted = bugfound_store::redact(&combined);
            let (stable, tail) = split_tail(&redacted, REDACT_CARRY);
            carry = tail.to_string();
            if !stable.is_empty() {
                let _ = events.send(RuntimeEvent::Delta {
                    session_id: session.clone(),
                    text: stable.to_string(),
                });
            }
        }
        if !carry.is_empty() {
            let _ = events.send(RuntimeEvent::Delta {
                session_id: session,
                text: bugfound_store::redact(&carry),
            });
        }
    })
}

/// Effective authorization and ROE bounds for one chat runner.
///
/// A locked per-session Scope & ROE profile is authoritative; an unlocked
/// profile (intake/discussion) falls back to the legacy global config scope.
/// The chat runner used to ignore the locked profile entirely, so filling
/// Scope & ROE in the drawer still produced `scope_in empty` denials.
#[derive(Debug, Clone)]
struct EffectiveSessionPolicy {
    scope: bugfound_policy::ScopeConfig,
    allowed_methods: Option<Vec<String>>,
    max_rps: Option<u64>,
    allow_network_write: bool,
    locked: bool,
}

impl EffectiveSessionPolicy {
    fn resolve(
        store: &Store,
        config: &AppConfig,
        session_id: Option<&str>,
    ) -> anyhow::Result<Self> {
        if let Some(session_id) = session_id {
            let profile = store.get_session_profile(session_id)?;
            if profile.is_locked() {
                return Ok(Self {
                    scope: crate::commands::scope_config_from_profile(&profile),
                    allowed_methods: if profile.allowed_methods.is_empty() {
                        None
                    } else {
                        Some(profile.allowed_methods.clone())
                    },
                    max_rps: Some(profile.max_rps.clamp(1, 30)),
                    allow_network_write: profile.allow_network_write,
                    locked: true,
                });
            }
        }
        Ok(Self {
            scope: config.scope.clone(),
            allowed_methods: None,
            max_rps: None,
            allow_network_write: config.network.allow_network_write,
            locked: false,
        })
    }
}

fn build_runner(
    store: &Store,
    config: &AppConfig,
    session_id: Option<&str>,
) -> anyhow::Result<Runner> {
    let budgets = config.effective_budgets();
    let effective = EffectiveSessionPolicy::resolve(store, config, session_id)?;
    let api_key = resolve_api_key(&config.llm.api_key)?;
    let llm_config = LlmConfig {
        base_url: config.llm.base_url.clone(),
        api_key,
        default_model: config.llm.default_model.clone(),
        fallback_models: config.llm.fallback_models.clone(),
        timeout_ms: config.llm.timeout_ms,
    };
    let llm: Arc<dyn Llm + Send + Sync> = Arc::new(LlmClient::new(llm_config)?);
    let mode = crate::config::parse_mode(&config.agent.mode).unwrap_or(Mode::Ask);
    // E11/A12: both layers see the same effective budgets; `0` means unset.
    let max_steps = budgets.max_steps;
    let max_tool_calls = budgets.max_tool_calls;
    let max_network_calls = budgets.max_network_calls;
    let requests_per_minute = budgets.requests_per_minute;
    let max_estimated_tokens = budgets.max_tokens;
    let policy = PolicyConfig {
        mode,
        scope: effective.scope.clone(),
        budgets: budgets.clone(),
        budget: budgets.clone(),
        rate_limits: budgets.clone(),
        rate_limit: budgets,
        ..Default::default()
    };
    let agent = AgentConfig {
        mode,
        max_steps,
        system_prompt: config.agent.system_prompt.clone(),
        max_tool_calls,
        max_network_calls,
        requests_per_minute,
        auto_approve_tools: config.agent.auto_approve_tools.clone(),
        auto_approve_all: config.agent.auto_approve_all,
        max_estimated_tokens,
        cost_per_1k_input: config.llm.cost_per_1k_input,
        cost_per_1k_output: config.llm.cost_per_1k_output,
        max_cost_usd: config.llm.max_cost_usd,
        stall_limit: 0,
        ..Default::default()
    };
    // E19: tools run inside the operator's configured workspace, never inside
    // a path supplied by the webview.
    let cwd = canonical_or_normalized(&workspace_root(config));
    let prompt_methods = effective
        .allowed_methods
        .clone()
        .unwrap_or_else(|| vec!["GET".into(), "HEAD".into(), "OPTIONS".into()]);
    let prompt_max_rps = effective.max_rps.unwrap_or(5);
    let mut tools = bugfound_tools::try_default_registry_with_options(
        &cwd,
        bugfound_tools::ToolOptions {
            scope_in: effective.scope.in_scope.clone(),
            scope_out: effective.scope.out_of_scope.clone(),
            allowed_methods: effective.allowed_methods,
            max_rps: effective.max_rps,
            allow_network_write: effective.allow_network_write,
            trusted_local_targets: config.network.trusted_local_targets.clone(),
            allow_proxy: config.network.allow_proxy,
            proxy_url: config.network.proxy_url.clone(),
            external_commands: config.external_tools.commands.clone(),
            ..Default::default()
        },
    )?;
    // Chat-native bug bounty controls: policy reading before scope and an
    // operator-approval-gated Scope & ROE lock from inside chat.
    tools.register_with_host_risk(Arc::new(crate::chat_agent::ChatScopeTool), "exec");
    tools.register_with_host_risk(Arc::new(crate::chat_agent::ProgramBriefTool), "network");
    let domain = Arc::new(crate::chat_agent::ChatBountyDomain::new(
        effective.locked,
        &effective.scope,
        &prompt_methods,
        prompt_max_rps,
        effective.allow_network_write,
    ));
    Ok(Runner::new(
        store.clone(),
        llm,
        tools,
        build_policy_config(policy),
        agent,
    )
    .with_domain(domain))
}

pub(crate) fn strip_http_response_headers(raw: &str) -> &str {
    let trimmed = raw.trim_start();
    if trimmed.starts_with("HTTP/") {
        if let Some(pos) = trimmed.find("\r\n\r\n") {
            return &trimmed[pos + 4..];
        }
        if let Some(pos) = trimmed.find("\n\n") {
            return &trimmed[pos + 2..];
        }
    }
    raw
}

/// Inspect a fetched program-brief response: reject empty bodies, WAF/bot
/// challenge pages, and empty JavaScript SPA shells so the caller surfaces an
/// actionable message instead of importing junk as scope.
pub(crate) fn inspect_brief_response(
    structured: Option<&serde_json::Value>,
    raw_response_or_text: &str,
) -> std::result::Result<String, (Option<u16>, &'static str, String)> {
    let status = structured
        .and_then(|v| v.get("status"))
        .and_then(serde_json::Value::as_u64)
        .map(|n| n as u16);

    let stripped = strip_http_response_headers(raw_response_or_text).trim();
    let body = if stripped.is_empty() {
        structured
            .and_then(|v| v.get("body"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or("")
    } else {
        stripped
    };

    if body.is_empty() {
        return Err((
            status,
            "empty_brief_response",
            "Fetched page returned an empty response body. Paste the program scope/ROE text directly into chat or the Scope Importer.".into(),
        ));
    }

    let body_lower = body.to_ascii_lowercase();
    let blocked_status = matches!(status, Some(401 | 403 | 429 | 503));
    let title_blocked = body_lower.contains("<title>access denied")
        || body_lower.contains("<title>403 forbidden")
        || body_lower.contains("<title>just a moment");
    let waf_marker = body_lower.contains("just a moment...")
        || body_lower.contains("cf-browser-verification")
        || body_lower.contains("/cdn-cgi/challenge-platform")
        || body_lower.contains("cf_chl_opt")
        || body_lower.contains("enable javascript and cookies to continue")
        || body_lower.contains("attention required! | cloudflare")
        || body_lower.contains("checking your browser before accessing")
        || body_lower.contains("perimeterx")
        || body_lower.contains("incapsula incident id")
        || title_blocked;

    if blocked_status || waf_marker {
        let status_label = status
            .map(|code| format!("HTTP {code} / "))
            .unwrap_or_default();
        return Err((
            status,
            "challenge_or_waf_detected",
            format!(
                "Program brief fetch was blocked ({status_label}bot-protection or JS challenge detected). Open the program page in your browser and paste its scope/ROE text directly into chat or Brief Importer."
            ),
        ));
    }

    let plain = bugfound_engagement::brief_plain_text(body);
    let looks_like_html = body_lower.contains("<html")
        || body_lower.contains("<!doctype")
        || body_lower.contains("<div");
    let has_spa_shell = body_lower.contains("id=\"root\"")
        || body_lower.contains("id=\"app\"")
        || body_lower.contains("id=\"__next\"")
        || body_lower.contains("id='root'")
        || body_lower.contains("id='app'")
        || body_lower.contains("id='__next'")
        || body_lower.contains("you need to enable javascript");
    let visible_chars: usize = plain
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("Program:"))
        .map(str::len)
        .sum();
    if looks_like_html && has_spa_shell && visible_chars < 120 {
        return Err((
            status,
            "empty_spa_shell",
            "Program page rendered as an empty JavaScript SPA shell without inline brief data. Open the page in a browser and paste the visible scope/ROE text into chat or Brief Importer.".into(),
        ));
    }

    Ok(body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn collect(events: &mpsc::Receiver<RuntimeEvent>) -> Vec<RuntimeEvent> {
        let mut out = Vec::new();
        while let Ok(event) = events.try_recv() {
            out.push(event);
        }
        out
    }

    #[test]
    fn runtime_event_serialization_is_tagged() {
        let event = RuntimeEvent::Delta {
            session_id: "s1".into(),
            text: "hello".into(),
        };
        let json = serde_json::to_string(&event).expect("serialize");
        assert!(json.contains("\"kind\":\"delta\""));
        // The webview reads `sessionId`; snake_case here used to make
        // `describeEvent` throw on `undefined.slice(...)` and blank the UI.
        assert!(json.contains("\"sessionId\":\"s1\""));
        assert!(json.contains("\"text\":\"hello\""));
    }

    #[test]
    fn status_starts_idle() {
        let store = bugfound_store::Store::open(":memory:").expect("store");
        let handle = RuntimeHandle::new(store);
        let status = handle.status();
        assert!(status.active_session.is_none());
        assert!(!status.busy);
    }

    #[test]
    fn stop_sets_flag_without_queueing() {
        let store = bugfound_store::Store::open(":memory:").expect("store");
        let session = store.create_session("stop me").expect("session");
        // No worker: this proves stop is entirely synchronous.
        let (handle, receiver) = RuntimeHandle::new_with_receiver(store.clone());

        handle.stop(session.id.clone());

        assert!(
            store
                .has_session_flag(&session.id, bugfound_core::STOP_REQUESTED_FLAG)
                .expect("flag"),
            "stop must persist the durable flag before returning"
        );
        assert!(
            !handle.status().busy,
            "stop must not fabricate a terminal busy=false"
        );
        assert!(
            receiver.try_recv().is_err(),
            "stop must not enqueue a worker command"
        );
    }

    #[test]
    fn steer_works_with_empty_api_key() {
        let store = bugfound_store::Store::open(":memory:").expect("store");
        let session = store.create_session("steer me").expect("session");
        assert!(AppConfig::default().llm.api_key.is_empty());
        let (handle, _receiver) = RuntimeHandle::new_with_receiver(store.clone());

        handle.steer(session.id.clone(), "new instruction".into());

        let items = store.list_pending_inbox(&session.id).expect("inbox");
        assert!(
            items
                .iter()
                .any(|item| item.kind == "steer" && item.payload_json.contains("new instruction")),
            "steer must land in the durable inbox without an LLM client"
        );
        assert!(
            ExecutionCoordinator::global()
                .take_wake_scoped(&session.id)
                .is_some(),
            "steer must ring the step-boundary doorbell"
        );
    }

    #[test]
    fn no_delta_after_finished() {
        let (delta_tx, delta_rx) = tokio::sync::mpsc::unbounded_channel();
        let (events_tx, events_rx) = mpsc::channel();
        let forwarder = forward_deltas(delta_rx, &events_tx, "s1".into());
        delta_tx.send("streamed text".into()).expect("send delta");
        drop(delta_tx);

        emit_terminal(forwarder, &events_tx, Ok(("s1".into(), "final".into())));

        let kinds: Vec<_> = collect(&events_rx)
            .into_iter()
            .map(|event| match event {
                RuntimeEvent::Delta { .. } => "delta",
                RuntimeEvent::Finished { .. } => "finished",
                RuntimeEvent::Error { .. } => "error",
                _ => "other",
            })
            .collect();
        assert_eq!(kinds, vec!["delta", "finished"]);
    }

    #[test]
    fn secret_split_across_deltas_is_redacted() {
        let (delta_tx, delta_rx) = tokio::sync::mpsc::unbounded_channel();
        let (events_tx, events_rx) = mpsc::channel();
        let forwarder = forward_deltas(delta_rx, &events_tx, "s1".into());
        delta_tx.send("result api_key=SUPER".into()).expect("send");
        delta_tx.send("SECRETVALUE99 ok".into()).expect("send");
        drop(delta_tx);
        forwarder.join().expect("forwarder");

        let visible: String = collect(&events_rx)
            .into_iter()
            .filter_map(|event| match event {
                RuntimeEvent::Delta { text, .. } => Some(text),
                _ => None,
            })
            .collect();
        assert!(
            !visible.contains("SUPERSECRETVALUE99"),
            "split secret leaked into deltas: {visible}"
        );
        assert!(
            visible.contains("api_key"),
            "benign text must survive redaction"
        );
    }

    #[test]
    fn approval_keeps_busy_until_finished() {
        let store = bugfound_store::Store::open(":memory:").expect("store");
        let (detached, receiver) = RuntimeHandle::new_with_receiver(store.clone());
        let (events_tx, _events_rx) = mpsc::channel();
        detached.decide(
            AppConfig::default(),
            "s1".into(),
            "approve".into(),
            events_tx,
            Some("appr-1".into()),
        );
        assert!(detached.status().busy, "busy must be set before enqueueing");
        match receiver.recv().expect("queued approval") {
            RuntimeCommand::Approval {
                session, decision, ..
            } => {
                assert_eq!(session, "s1");
                assert_eq!(decision, "approve");
            }
            _ => panic!("expected an Approval command"),
        }

        // A live worker emits a terminal event before clearing busy.
        let handle = RuntimeHandle::new(store);
        let (events_tx, events_rx) = mpsc::channel();
        handle.decide(
            AppConfig::default(),
            "s1".into(),
            "approve".into(),
            events_tx,
            Some("appr-1".into()),
        );
        // T6: Approval now emits Started first; skip non-terminal events
        // until the terminal one arrives.
        let mut terminal = None;
        while terminal.is_none() {
            match events_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(event @ (RuntimeEvent::Finished { .. } | RuntimeEvent::Error { .. })) => {
                    terminal = Some(event);
                }
                Ok(_) => continue,
                Err(err) => panic!("waiting for terminal event: {err}"),
            }
        }
        let terminal = terminal.expect("terminal event seen");
        assert!(matches!(
            terminal,
            RuntimeEvent::Finished { .. } | RuntimeEvent::Error { .. }
        ));
        let deadline = Instant::now() + Duration::from_secs(5);
        while handle.status().busy && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !handle.status().busy,
            "busy must clear after the terminal event"
        );
    }

    fn runner_test_config() -> AppConfig {
        let mut config = AppConfig::default();
        config.llm.api_key = "test-key".into();
        config.llm.base_url = "https://api.openai.com".into();
        config.workspace = std::env::temp_dir().to_string_lossy().into_owned();
        config.agent.workspace = config.workspace.clone();
        config
    }

    #[test]
    fn locked_session_profile_drives_chat_runner_scope_and_roe() {
        let store = bugfound_store::Store::open(":memory:").expect("store");
        let session = store.create_session("locked profile").expect("session");
        let mut profile = store.get_session_profile(&session.id).expect("profile");
        profile.scope_status = "locked".into();
        profile.program_name = "CAKE".into();
        profile.in_scope = vec!["security.cake.com".into()];
        profile.out_of_scope = vec!["out.security.cake.com".into()];
        profile.allowed_methods = vec!["GET".into()];
        profile.max_rps = 3;
        profile.allow_network_write = false;
        profile.roe_notes = "read-only triage".into();
        store.save_session_profile(&profile).expect("save profile");

        let config = runner_test_config();
        let runner = build_runner(&store, &config, Some(&session.id)).expect("runner");
        let scope = &runner.policy.config().scope;
        assert_eq!(scope.in_scope, vec!["security.cake.com".to_string()]);
        assert_eq!(
            scope.out_of_scope,
            vec!["out.security.cake.com".to_string()]
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio");
        runtime.block_on(async {
            let dns = runner.tools.get("dns_lookup").expect("dns_lookup tool");
            let denied = dns
                .run(serde_json::json!({"host": "evil.example"}))
                .await
                .expect("denial result");
            assert!(!denied.ok, "out-of-scope DNS lookup must be denied");
            assert!(
                denied.output.contains("target_not_in_scope"),
                "{}",
                denied.output
            );

            let http = runner.tools.get("http_request").expect("http_request tool");
            let blocked = http
                .run(serde_json::json!({
                    "url": "https://security.cake.com/",
                    "method": "POST"
                }))
                .await
                .expect("method gate result");
            assert!(
                !blocked.ok,
                "POST must be blocked by profile allowed_methods"
            );
            assert!(
                blocked.output.contains("method_not_allowed"),
                "{}",
                blocked.output
            );
        });
    }

    #[test]
    fn unlocked_session_profile_keeps_global_scope_fallback() {
        let store = bugfound_store::Store::open(":memory:").expect("store");
        let session = store.create_session("draft profile").expect("session");
        let mut profile = store.get_session_profile(&session.id).expect("profile");
        profile.in_scope = vec!["draft.example".into()];
        store.save_session_profile(&profile).expect("save profile");

        let mut config = runner_test_config();
        config.scope.in_scope = vec!["global.example".into()];
        let effective = EffectiveSessionPolicy::resolve(&store, &config, Some(&session.id))
            .expect("effective policy");
        assert_eq!(
            effective.scope.in_scope,
            vec!["global.example".to_string()],
            "an unlocked draft must not widen or replace the active scope"
        );

        let locked = {
            let mut profile = store.get_session_profile(&session.id).expect("profile");
            profile.scope_status = "locked".into();
            store
                .save_session_profile(&profile)
                .expect("save locked profile");
            EffectiveSessionPolicy::resolve(&store, &config, Some(&session.id))
                .expect("effective policy")
        };
        assert_eq!(
            locked.scope.in_scope,
            vec!["draft.example".to_string()],
            "a locked profile overrides the global fallback"
        );
    }

    #[test]
    fn chat_runner_exposes_chat_tools_and_bounty_prompt() {
        let store = bugfound_store::Store::open(":memory:").expect("store");
        let session = store.create_session("chat tools").expect("session");
        let mut profile = store.get_session_profile(&session.id).expect("profile");
        profile.scope_status = "locked".into();
        profile.program_name = "CAKE".into();
        profile.in_scope = vec!["security.cake.com".into()];
        profile.allow_network_write = false;
        store.save_session_profile(&profile).expect("save profile");

        let config = runner_test_config();
        let runner = build_runner(&store, &config, Some(&session.id)).expect("runner");
        assert!(runner.tools.get("session_scope").is_some());
        assert!(runner.tools.get("program_brief").is_some());
        let prompt = runner
            .domain
            .additional_system_prompt()
            .expect("bounty prompt");
        assert!(prompt.contains("Chat bug bounty agent mode"), "{prompt}");
        assert!(prompt.contains("Status: LOCKED"), "{prompt}");
        assert!(prompt.contains("security.cake.com"), "{prompt}");
        assert!(prompt.contains("program_brief"), "{prompt}");
        assert!(prompt.contains("session_scope"), "{prompt}");
    }

    #[test]
    fn program_brief_tool_parses_pasted_policy_before_scope_lock() {
        use bugfound_tools::Tool;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio");
        let result = runtime
            .block_on(crate::chat_agent::ProgramBriefTool.run(serde_json::json!({
                "raw_text": "Program: CAKE\nIn scope:\n- security.cake.com\nOut of scope:\n- blog.cake.com\nRules of engagement:\nMaximum 3 requests per second.\n"
            })))
            .expect("brief tool");
        assert!(result.ok, "{}", result.output);
        let structured = result.structured.expect("structured brief");
        let in_scope: Vec<&str> = structured["in_scope"]
            .as_array()
            .expect("in_scope array")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        assert!(
            in_scope.contains(&"security.cake.com"),
            "in_scope={in_scope:?}, output={}",
            result.output
        );
        let out_of_scope: Vec<&str> = structured["out_of_scope"]
            .as_array()
            .expect("out_of_scope array")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        assert!(
            out_of_scope.contains(&"blog.cake.com"),
            "out_of_scope={out_of_scope:?}, output={}",
            result.output
        );
        assert_eq!(structured["max_rps"], serde_json::json!(3));
    }

    #[test]
    fn approved_chat_scope_tool_persists_locked_profile_and_goal_lock() {
        use bugfound_kernel_traits::ToolResultSink;
        use bugfound_tools::Tool;

        let store = bugfound_store::Store::open(":memory:").expect("store");
        let session = store.create_session("chat scope lock").expect("session");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio");
        let result = runtime
            .block_on(crate::chat_agent::ChatScopeTool.run(serde_json::json!({
                "program_name": "CAKE",
                "program_url": "https://security.cake.com/",
                "in_scope": ["security.cake.com"],
                "out_of_scope": ["blog.cake.com"],
                "allowed_methods": ["GET"],
                "max_rps": 3,
                "allow_network_write": false,
                "roe_notes": "read-only triage"
            })))
            .expect("scope tool");
        assert!(result.ok, "{}", result.output);

        let domain = crate::chat_agent::ChatBountyDomain::new(
            false,
            &bugfound_policy::ScopeConfig::default(),
            &[],
            5,
            false,
        );
        domain.on_tool_result(
            &store,
            &session.id,
            bugfound_tools::SESSION_SCOPE_TOOL,
            &serde_json::json!({}),
            &result,
        );

        let profile = store.get_session_profile(&session.id).expect("profile");
        assert!(
            profile.is_locked(),
            "approved chat scope must lock the profile"
        );
        assert_eq!(profile.in_scope, vec!["security.cake.com".to_string()]);
        assert_eq!(profile.out_of_scope, vec!["blog.cake.com".to_string()]);
        assert_eq!(profile.allowed_methods, vec!["GET".to_string()]);
        assert_eq!(profile.max_rps, 3);
        assert!(!profile.allow_network_write);
        let stored_lock = store
            .get_goal_lock(&session.id)
            .expect("read goal lock")
            .expect("goal lock must be bound");

        let config = runner_test_config();
        let effective = EffectiveSessionPolicy::resolve(&store, &config, Some(&session.id))
            .expect("effective policy");
        assert!(effective.locked);
        assert_eq!(
            effective.scope.in_scope,
            vec!["security.cake.com".to_string()]
        );
        assert_eq!(effective.max_rps, Some(3));
        bugfound_core::sync_session_goal_lock(&store, &session.id, &effective.scope, "verify")
            .expect("sync lock");
        assert_eq!(
            store
                .get_goal_lock(&session.id)
                .expect("read")
                .expect("lock"),
            stored_lock,
            "goal lock must match the scope resolved for the next chat turn"
        );
    }
}
