//! Business handlers shared by the Tauri shell. These functions have no Tauri
//! attributes so they can be tested and reused by another surface.

use crate::dto::{
    AppError, AppResult, AppSnapshot, ApprovalSummary, AuditEventView, BriefImportInput,
    BriefImportResult, BudgetStatus, EvidenceCaptureView, EvidenceDiffView, ExtendedSettingsInput,
    FindingSummary, InvestigationView, ProviderSaveInput, ProviderView, ReplayRequestInput,
    ReplayResultView, ReportView, SessionProfilePatch, SessionProfileView, SessionSummary,
    TimelineItem,
};
use crate::projection;
use crate::AppState;
use bugfound_store::redact;
use bugfound_tools::{HttpDiffTool, HttpReplayTool, HttpRequestTool, Tool, ToolOptions};

/// Initial handshake: the frontend calls this once on mount and receives a
/// complete, redacted projection of the store and non-secret settings.
pub fn app_ready(state: &AppState) -> AppResult<AppSnapshot> {
    let config = state
        .config
        .lock()
        .map_err(|e| crate::dto::AppError::Config(format!("config lock poisoned: {e}")))?;
    let mut snapshot = projection::app_snapshot(&state.store, &config)
        .map_err(|e| crate::dto::AppError::Storage(e.to_string()))?;
    // M4: startup warnings embed absolute paths and raw OS errors; redact
    // before they cross IPC to the webview.
    snapshot.startup_warnings = state
        .startup_warnings
        .iter()
        .map(|warning| redact(warning))
        .collect();
    if !snapshot.startup_warnings.is_empty() {
        snapshot.status = "degraded".into();
    }
    Ok(snapshot)
}

fn storage<T>(value: anyhow::Result<T>) -> AppResult<T> {
    value.map_err(|error| crate::dto::AppError::Storage(error.to_string()))
}

/// Session list for the sidebar. Strings are redacted in the projection layer.
pub fn sessions_list(state: &AppState) -> AppResult<Vec<SessionSummary>> {
    let sessions = storage(state.store.list_sessions(200))?;
    Ok(sessions
        .into_iter()
        .map(|session| SessionSummary {
            id: session.id,
            title: redact(&session.goal),
            state: session.state,
            model: session.model.map(|model| redact(&model)),
            created_at: session.created_at,
            updated_at: session.updated_at,
        })
        .collect())
}

pub fn session_history(state: &AppState, session_id: &str) -> AppResult<Vec<TimelineItem>> {
    let mut out = Vec::new();
    // Durable messages keep their on-disk order: that is the conversation.
    for message in storage(state.store.list_messages(session_id))? {
        let kind = match message.role.as_str() {
            "user" => "user",
            "system" => "system",
            "tool" => "activity",
            _ => "assistant",
        };
        out.push(TimelineItem {
            id: message.id,
            kind: kind.into(),
            role: message.role,
            text: redact(&message.content),
            // `messages` has no timestamp column; only event rows carry one.
            ts: None,
            meta: None,
        });
    }
    // Events are the activity stream. The renderer collapses them by default
    // and reveals them in Verbose mode; no raw tool bytes cross the bridge.
    for event in storage(state.store.list_events(session_id, 200))? {
        out.push(TimelineItem {
            id: event.id,
            kind: "activity".into(),
            role: "event".into(),
            text: redact(&event.message),
            ts: Some(event.created_at),
            meta: Some(redact(&format!("{} · {}", event.level, event.kind))),
        });
    }
    Ok(out)
}

/// Usage/limit snapshot for the composer's control row. Both the counters and
/// the limits come from Rust; the renderer only formats them.
pub fn budget_status(state: &AppState, session_id: &str) -> AppResult<BudgetStatus> {
    let usage = storage(state.store.budget_usage(session_id))?;
    let tokens = storage(state.store.token_usage(session_id))?;
    let limits = {
        let config = state
            .config
            .lock()
            .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?;
        config.effective_budgets()
    };
    Ok(BudgetStatus {
        steps_used: usage.steps_used,
        steps_max: limits.max_steps,
        tool_calls_used: usage.tool_calls_used,
        tool_calls_max: limits.max_tool_calls,
        network_calls_used: usage.network_calls_used,
        network_calls_max: limits.max_network_calls,
        calls_in_window: usage.calls_in_window,
        rpm_max: limits.requests_per_minute,
        tokens_used: tokens
            .prompt_tokens
            .saturating_add(tokens.completion_tokens),
        tokens_max: limits.max_tokens,
    })
}

/// Switch the approval policy for new and running turns. Only the two modes
/// the policy layer actually implements are accepted; no bypass opt-in.
pub fn mode_set(state: &AppState, mode: String) -> AppResult<String> {
    let normalized = match mode.trim() {
        "ask" => "ask".to_string(),
        "full_auto" => "full_auto".to_string(),
        _ => {
            return Err(AppError::InvalidInput(
                "mode must be ask or full_auto".into(),
            ))
        }
    };
    let mut config = state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?
        .clone();
    config.agent.mode = normalized.clone();
    config
        .validate_shape()
        .map_err(|error| AppError::Config(error.to_string()))?;
    config
        .save(&state.config_path)
        .map_err(|error| AppError::Config(error.to_string()))?;
    *state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))? = config;
    Ok(normalized)
}

/// Change the default model for new turns from the composer's control row.
/// The value is persisted by the same merge path as Settings.
pub fn model_set(state: &AppState, model: String) -> AppResult<String> {
    let model = model.trim().to_string();
    let mut config = state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?
        .clone();
    // Empty means "auto (discovery)"; no model name is persisted.
    config.llm.default_model = if model.is_empty() {
        None
    } else {
        Some(model.clone())
    };
    config
        .validate_shape()
        .map_err(|error| AppError::Config(error.to_string()))?;
    config
        .save(&state.config_path)
        .map_err(|error| AppError::Config(error.to_string()))?;
    *state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))? = config;
    Ok(model)
}

/// Guard used by `runtime_decide`: a decision must name the approval the
/// operator actually clicked, not merely the session that owns it.
pub fn assert_pending_approval(
    state: &AppState,
    session_id: &str,
    approval_id: &str,
) -> AppResult<()> {
    match storage(state.store.get_pending_approval(session_id))? {
        Some(approval) if approval.id == approval_id => Ok(()),
        _ => Err(AppError::InvalidInput(
            "approval is no longer pending for this session".into(),
        )),
    }
}

pub fn approvals_list(state: &AppState, session_id: &str) -> AppResult<Vec<ApprovalSummary>> {
    let approvals = storage(state.store.list_pending_approvals(session_id))?;
    Ok(approvals
        .into_iter()
        .map(|approval| ApprovalSummary {
            id: approval.id,
            session_id: approval.session_id,
            tool: redact(&approval.tool_name),
            risk: redact(&approval.risk),
            reason: approval.reason.map(|reason| redact(&reason)),
            args_redacted: redact(&approval.args_json),
            expires_at: approval.expires_at,
        })
        .collect())
}

/// All pending approvals across recent sessions, for the operator queue.
pub fn pending_approvals(state: &AppState) -> AppResult<Vec<ApprovalSummary>> {
    let mut out = Vec::new();
    for session in storage(state.store.list_sessions(200))? {
        for approval in storage(state.store.list_pending_approvals(&session.id))? {
            out.push(ApprovalSummary {
                id: approval.id,
                session_id: approval.session_id,
                tool: redact(&approval.tool_name),
                risk: redact(&approval.risk),
                reason: approval.reason.map(|reason| redact(&reason)),
                args_redacted: redact(&approval.args_json),
                expires_at: approval.expires_at,
            });
        }
    }
    Ok(out)
}

pub fn findings_list(state: &AppState, session_id: &str) -> AppResult<Vec<FindingSummary>> {
    let findings = storage(state.store.list_findings(session_id))?;
    Ok(findings
        .into_iter()
        .map(|finding| {
            let (verdict, confidence, catalog_version, tlp_label) = state
                .store
                .finding_provenance(&finding.id)
                .ok()
                .flatten()
                .map(|provenance| {
                    (
                        provenance.verdict,
                        provenance.confidence,
                        provenance.catalog_version,
                        provenance.tlp_label,
                    )
                })
                .unwrap_or_else(|| {
                    (
                        finding.verdict.unwrap_or_else(|| "observed".into()),
                        "unknown".into(),
                        String::new(),
                        String::new(),
                    )
                });
            FindingSummary {
                id: redact(&finding.id),
                title: redact(&finding.title),
                severity: redact(&finding.severity),
                status: redact(&finding.status),
                verdict: redact(&verdict),
                confidence,
                catalog_version,
                tlp_label,
            }
        })
        .collect())
}

pub fn investigation_view(
    state: &AppState,
    engagement_id: &str,
) -> AppResult<Option<InvestigationView>> {
    let Some(row) = storage(state.store.get_investigation_state(engagement_id))? else {
        return Ok(None);
    };
    let value: serde_json::Value = serde_json::from_str(&row.state_json).map_err(|error| {
        crate::dto::AppError::Storage(format!("invalid investigation state: {error}"))
    })?;
    let count = |key: &str| -> usize {
        value
            .get(key)
            .and_then(serde_json::Value::as_array)
            .map(Vec::len)
            .unwrap_or(0)
    };
    let string = |key: &str| -> String {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Ok(Some(InvestigationView {
        engagement_id: engagement_id.to_string(),
        revision: row.revision,
        phase: string("phase"),
        catalog_version: value
            .get("plan")
            .and_then(|plan| plan.get("catalog_version"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        tlp_label: string("tlp_label"),
        plan_steps: value
            .get("plan")
            .and_then(|plan| plan.get("steps"))
            .and_then(serde_json::Value::as_array)
            .map(Vec::len)
            .unwrap_or(0),
        open_hypotheses: count("hypotheses"),
        coverage_rows: count("coverage"),
        reflections: count("reflections"),
    }))
}

pub fn audit_events(
    state: &AppState,
    engagement_id: &str,
    limit: usize,
) -> AppResult<Vec<AuditEventView>> {
    // M3: the webview-supplied limit is clamped — an unbounded value would
    // load and serialize the whole table across IPC (local DoS).
    let limit = limit.clamp(1, 500);
    let events = storage(state.store.list_investigation_events(engagement_id, limit))?;
    Ok(events
        .into_iter()
        .map(|event| AuditEventView {
            kind: event.kind,
            actor: event.actor,
            step_id: event.step_id,
            payload_json: redact(&event.payload_json),
        })
        .collect())
}

pub fn report_read(state: &AppState, engagement_id: &str) -> AppResult<ReportView> {
    // E13: verify the exact on-disk bytes against the recorded digest *before*
    // any redaction or projection. `latest_report_path` remains a thin wrapper
    // over `latest_report` for callers that only need the location.
    let record = storage(state.store.latest_report(engagement_id))?.ok_or_else(|| {
        crate::dto::AppError::InvalidInput("no report for this engagement".into())
    })?;
    let path = std::path::PathBuf::from(record.path);
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map_err(|error| crate::dto::AppError::Storage(error.to_string()))?
            .join(path)
    };
    // S8: constrain the recorded path to the configured workspace. The hash
    // check below still applies, but a DB row must not aim the reader at an
    // arbitrary file outside the engagement tree.
    let workspace = state
        .config
        .lock()
        .map(|config| config.workspace.clone())
        .unwrap_or_else(|_| ".".to_string());
    let root = std::fs::canonicalize(&workspace)
        .unwrap_or_else(|_| std::env::current_dir().unwrap_or_default());
    let canonical = std::fs::canonicalize(&path)
        .map_err(|error| crate::dto::AppError::Storage(format!("read report: {error}")))?;
    if !canonical.starts_with(&root) {
        return Err(crate::dto::AppError::InvalidInput(
            "report path escapes the workspace".into(),
        ));
    }
    let path = canonical;
    let bytes = std::fs::read(&path)
        .map_err(|error| crate::dto::AppError::Storage(format!("read report: {error}")))?;
    if !bugfound_store::verify_report_hash(&record.sha256, &bytes) {
        return Err(crate::dto::AppError::Storage(
            "report integrity check failed".into(),
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|error| crate::dto::AppError::Storage(format!("read report: {error}")))?;
    Ok(ReportView {
        path: redact(&path.display().to_string()),
        text: redact(&text),
    })
}

/// Save the full Settings surface (workspace, budgets, scope, network,
/// external tools, LLM endpoint). Every field is optional; absent keys leave
/// the current value untouched. The API key is write-only.
pub fn settings_save_extended(state: &AppState, update: ExtendedSettingsInput) -> AppResult<()> {
    let mut config = state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?
        .clone();

    if let Some(workspace) = update.workspace {
        let trimmed = workspace.trim();
        if !trimmed.is_empty() {
            config.workspace = trimmed.to_string();
            config.agent.workspace = trimmed.to_string();
        }
    }
    if let Some(retention_days) = update.retention_days {
        config.storage.retention_days = retention_days;
    }
    if let Some(api_key) = update.api_key {
        let trimmed = api_key.trim();
        if !trimmed.is_empty() {
            config.llm.api_key = trimmed.to_string();
        }
    }
    let base_url_provided = update.base_url.is_some();
    if let Some(base_url) = update.base_url {
        let mut normalized = bugfound_llm::normalize_base_url(&base_url);
        if config.llm.api_key.starts_with("sk-or-")
            && (normalized.is_empty()
                || normalized.eq_ignore_ascii_case("https://api.openai.com")
                || normalized.eq_ignore_ascii_case("https://api.openai.com/v1"))
        {
            normalized = "https://openrouter.ai/api/v1".to_string();
        }
        if !normalized.is_empty() {
            config.llm.base_url = normalized;
        }
    }
    if let Some(default_model) = update.default_model {
        let trimmed = default_model.trim();
        config.llm.default_model = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    } else if base_url_provided {
        // Explicit `defaultModel: null` clears the saved default model.
        config.llm.default_model = None;
    }
    if let Some(timeout_ms) = update.timeout_ms {
        config.llm.timeout_ms = timeout_ms.max(1_000);
    }
    if let Some(mode) = update.mode {
        let normalized = match mode.trim() {
            "ask" => "ask".to_string(),
            "full_auto" | "full-auto" => "full_auto".to_string(),
            other => {
                return Err(AppError::InvalidInput(format!(
                    "invalid mode '{other}' (expected ask or full_auto)"
                )));
            }
        };
        config.agent.mode = normalized;
    }
    if let Some(llm_planning) = update.llm_planning {
        config.agent.llm_planning = llm_planning;
    }
    if let Some(budgets) = update.budgets {
        config.policy.max_steps_budget = budgets.max_steps;
        config.policy.max_tool_calls_budget = budgets.max_tool_calls;
        config.policy.max_network_calls_budget = budgets.max_network_calls;
        config.policy.requests_per_minute_budget = budgets.requests_per_minute;
        config.policy.max_tokens_budget = budgets.max_tokens;
        config.agent.max_steps = budgets.max_steps;
        config.agent.max_tool_calls = budgets.max_tool_calls;
        config.agent.max_network_calls = budgets.max_network_calls;
        config.agent.requests_per_minute = budgets.requests_per_minute;
        config.agent.max_estimated_tokens = budgets.max_tokens;
    }
    if let Some(scope) = update.scope {
        config.scope.in_scope = clean_list(scope.in_scope);
        config.scope.out_of_scope = clean_list(scope.out_of_scope);
        config.scope.notes = Some(scope.notes.trim().to_string());
    }
    if let Some(network) = update.network {
        config.network.allow_proxy = network.allow_proxy;
        let proxy = network.proxy_url.trim().to_string();
        config.network.proxy_url = if proxy.is_empty() { None } else { Some(proxy) };
        config.network.allow_network_write = network.allow_network_write;
        config.network.allow_intrusive = network.allow_intrusive;
    }
    if let Some(external) = update.external_tools {
        config.external_tools.enabled = external.enabled;
        config.external_tools.auto_detect = external.auto_detect;
        match external.browser_adapter.trim().to_ascii_lowercase().as_str() {
            "disabled" => {
                config.external_tools.commands.remove("chrome_mcp");
                config.external_tools.commands.remove("playwright");
            }
            "playwright" => {
                config.external_tools.commands.remove("chrome_mcp");
                config
                    .external_tools
                    .commands
                    .entry("playwright".into())
                    .or_insert_with(|| {
                        "node eval/fixtures/browser/playwright-wrapper.js {action} {url} {selector}"
                            .into()
                    });
            }
            "chrome_mcp" => {
                config.external_tools.commands.remove("playwright");
                config
                    .external_tools
                    .commands
                    .entry("chrome_mcp".into())
                    .or_insert_with(|| {
                        "node eval/fixtures/chrome-mcp/chrome-mcp-wrapper.js {action} {url} {selector}"
                            .into()
                    });
            }
            _ => {}
        }
    }

    // Keep the active managed-provider entry in step with direct endpoint
    // edits, otherwise the provider list would show stale credentials.
    if let Some(active) = config.llm.active_provider.clone() {
        let base_url = config.llm.base_url.clone();
        let api_key = config.llm.api_key.clone();
        if let Some(entry) = config
            .llm
            .providers
            .iter_mut()
            .find(|provider| provider.id == active)
        {
            entry.base_url = base_url;
            entry.api_key = api_key;
        }
    }

    config
        .validate_shape()
        .map_err(|error| AppError::Config(error.to_string()))?;
    config
        .save(&state.config_path)
        .map_err(|error| AppError::Config(error.to_string()))?;
    *state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))? = config;
    Ok(())
}

/// Expose only how the key is stored, never the value.
fn api_key_source(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        "missing".into()
    } else if raw.starts_with("env:") {
        "env".into()
    } else {
        "literal".into()
    }
}

/// Only an `env:VAR` reference is safe to echo back as a hint.
fn api_key_hint(raw: &str) -> String {
    let raw = raw.trim();
    if raw.starts_with("env:") && raw.len() > 4 {
        redact(raw)
    } else {
        String::new()
    }
}

fn provider_view(
    provider: &crate::config::ProviderEntry,
    active_id: Option<&str>,
) -> ProviderView {
    ProviderView {
        id: provider.id.clone(),
        label: provider.label.clone(),
        base_url: redact(&provider.base_url),
        active: active_id == Some(provider.id.as_str()),
        api_key_source: api_key_source(&provider.api_key),
        api_key_hint: api_key_hint(&provider.api_key),
    }
}

fn provider_slug(label: &str) -> String {
    let mut slug = String::new();
    for ch in label.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "provider".into()
    } else {
        slug
    }
}

/// Every managed provider, with the active one flagged. Keys stay on disk.
pub fn providers_list(state: &AppState) -> AppResult<Vec<ProviderView>> {
    let config = state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?
        .clone();
    let active_id = config.llm.active_provider.as_deref();
    Ok(config
        .llm
        .providers
        .iter()
        .map(|provider| provider_view(provider, active_id))
        .collect())
}

/// Create or update a provider. A new provider is activated when none is yet.
pub fn provider_save(state: &AppState, input: ProviderSaveInput) -> AppResult<ProviderView> {
    let mut config = state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?
        .clone();

    let label = input.label.trim().to_string();
    if label.is_empty() {
        return Err(AppError::InvalidInput("Provider name is required.".into()));
    }
    let base_url = bugfound_llm::normalize_base_url(&input.base_url);
    if base_url.is_empty() {
        return Err(AppError::InvalidInput("Provider base URL is required.".into()));
    }
    bugfound_llm::validate_base_url(&base_url)
        .map_err(|error| AppError::InvalidInput(error.to_string()))?;

    let requested_id = input
        .id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    let id = match requested_id {
        Some(id) => id.to_string(),
        None => {
            let base = provider_slug(&label);
            let mut candidate = base.clone();
            let mut suffix = 2;
            while config.llm.providers.iter().any(|p| p.id == candidate) {
                candidate = format!("{base}-{suffix}");
                suffix += 1;
            }
            candidate
        }
    };

    let existing = config.llm.providers.iter().position(|p| p.id == id);
    let typed_key = input.api_key.unwrap_or_default().trim().to_string();
    let api_key = if typed_key.is_empty() {
        existing
            .map(|index| config.llm.providers[index].api_key.clone())
            .unwrap_or_default()
    } else {
        typed_key
    };
    let entry = crate::config::ProviderEntry {
        id: id.clone(),
        label,
        base_url,
        api_key,
    };
    match existing {
        Some(index) => config.llm.providers[index] = entry.clone(),
        None => config.llm.providers.push(entry.clone()),
    }

    // The first provider becomes active automatically; an explicit
    // `activate` (or a re-save of the active provider) mirrors it into the
    // canonical llm endpoint.
    let should_activate = input.activate
        || config.llm.active_provider.is_none()
        || config.llm.active_provider.as_deref() == Some(id.as_str());
    if should_activate {
        config.llm.active_provider = Some(id.clone());
        config.llm.base_url = entry.base_url.clone();
        config.llm.api_key = entry.api_key.clone();
    }

    config
        .validate_shape()
        .map_err(|error| AppError::Config(error.to_string()))?;
    config
        .save(&state.config_path)
        .map_err(|error| AppError::Config(error.to_string()))?;
    *state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))? = config;
    Ok(provider_view(&entry, Some(id.as_str())))
}

/// Remove a provider. Deleting the active one promotes the next remaining
/// provider; the canonical endpoint is left untouched when none remain.
pub fn provider_delete(state: &AppState, id: &str) -> AppResult<()> {
    let mut config = state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?
        .clone();
    let id = id.trim();
    let before = config.llm.providers.len();
    config.llm.providers.retain(|provider| provider.id != id);
    if config.llm.providers.len() == before {
        return Err(AppError::InvalidInput(format!(
            "Provider '{id}' not found."
        )));
    }
    if config.llm.active_provider.as_deref() == Some(id) {
        match config.llm.providers.first() {
            Some(next) => {
                config.llm.active_provider = Some(next.id.clone());
                config.llm.base_url = next.base_url.clone();
                config.llm.api_key = next.api_key.clone();
            }
            None => config.llm.active_provider = None,
        }
    }
    config
        .validate_shape()
        .map_err(|error| AppError::Config(error.to_string()))?;
    config
        .save(&state.config_path)
        .map_err(|error| AppError::Config(error.to_string()))?;
    *state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))? = config;
    Ok(())
}

/// Make a provider the one new turns use.
pub fn provider_activate(state: &AppState, id: &str) -> AppResult<ProviderView> {
    let mut config = state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?
        .clone();
    let id = id.trim();
    let entry = config
        .llm
        .providers
        .iter()
        .find(|provider| provider.id == id)
        .cloned()
        .ok_or_else(|| AppError::InvalidInput(format!("Provider '{id}' not found.")))?;
    config.llm.active_provider = Some(entry.id.clone());
    config.llm.base_url = entry.base_url.clone();
    config.llm.api_key = entry.api_key.clone();
    config
        .validate_shape()
        .map_err(|error| AppError::Config(error.to_string()))?;
    config
        .save(&state.config_path)
        .map_err(|error| AppError::Config(error.to_string()))?;
    *state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))? = config;
    Ok(provider_view(&entry, Some(id)))
}

fn clean_list(items: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for raw in items {
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(trimmed);
        }
    }
    out
}

fn valid_phase(phase: &str) -> Option<&'static str> {
    match phase.trim().to_ascii_lowercase().as_str() {
        "intake" => Some("intake"),
        "recon" => Some("recon"),
        "mapping" => Some("mapping"),
        "hypothesis" => Some("hypothesis"),
        "verification" => Some("verification"),
        "reporting" => Some("reporting"),
        _ => None,
    }
}

pub fn session_profile_get(state: &AppState, session_id: &str) -> AppResult<SessionProfileView> {
    storage(state.store.get_session_profile(session_id))
}

pub(crate) fn scope_config_from_profile(
    profile: &bugfound_store::SessionProfile,
) -> bugfound_policy::ScopeConfig {
    if profile.is_locked() {
        bugfound_policy::ScopeConfig {
            engagement: if profile.program_name.trim().is_empty() {
                None
            } else {
                Some(profile.program_name.clone())
            },
            in_scope: profile.in_scope.clone(),
            out_of_scope: profile.out_of_scope.clone(),
            notes: Some(profile.roe_notes.clone()),
        }
    } else {
        bugfound_policy::ScopeConfig::default()
    }
}

pub(crate) fn sync_goal_lock_for_profile(
    store: &bugfound_store::Store,
    session_id: &str,
    profile: &bugfound_store::SessionProfile,
    reason: &str,
) {
    let has_lock = store
        .get_goal_lock(session_id)
        .ok()
        .flatten()
        .is_some();
    if profile.is_locked() || has_lock {
        let scope = scope_config_from_profile(profile);
        let _ = bugfound_core::sync_session_goal_lock(store, session_id, &scope, reason);
    }
}

pub fn session_profile_save(
    state: &AppState,
    session_id: &str,
    patch: SessionProfilePatch,
) -> AppResult<SessionProfileView> {
    let mut profile = storage(state.store.get_session_profile(session_id))?;
    if let Some(name) = patch.program_name {
        profile.program_name = name.trim().to_string();
    }
    if let Some(url) = patch.program_url {
        profile.program_url = url.trim().to_string();
    }
    if let Some(platform) = patch.platform {
        let normalized = platform.trim().to_ascii_lowercase();
        if matches!(
            normalized.as_str(),
            "generic" | "hackerone" | "bugcrowd" | "intigriti"
        ) {
            profile.platform = normalized;
        }
    }
    if let Some(tlp) = patch.tlp_label {
        let trimmed = tlp.trim();
        if !trimmed.is_empty() {
            profile.tlp_label = trimmed.to_string();
        }
    }
    if let Some(in_scope) = patch.in_scope {
        profile.in_scope = clean_list(in_scope);
    }
    if let Some(out_of_scope) = patch.out_of_scope {
        profile.out_of_scope = clean_list(out_of_scope);
    }
    if let Some(methods) = patch.allowed_methods {
        let cleaned = clean_list(
            methods
                .into_iter()
                .map(|m| m.trim().to_ascii_uppercase())
                .collect(),
        );
        if !cleaned.is_empty() {
            profile.allowed_methods = cleaned;
        }
    }
    if let Some(max_rps) = patch.max_rps {
        profile.max_rps = max_rps.clamp(1, 30);
    }
    if let Some(allow_write) = patch.allow_network_write {
        profile.allow_network_write = allow_write;
    }
    if let Some(notes) = patch.roe_notes {
        profile.roe_notes = notes.trim().to_string();
    }
    if let Some(phase) = patch.phase {
        if let Some(valid) = valid_phase(&phase) {
            profile.phase = valid.to_string();
        }
    }
    if profile.in_scope.is_empty() && profile.scope_status == "locked" {
        profile.scope_status = "unlocked".into();
        profile.run_status = "paused".into();
        state.runtime.pause(session_id);
    }
    let saved = storage(state.store.save_session_profile(&profile))?;
    sync_goal_lock_for_profile(
        &state.store,
        session_id,
        &saved,
        "goal lock synced after Scope & ROE profile save",
    );
    Ok(saved)
}

pub fn session_scope_lock(
    state: &AppState,
    session_id: &str,
    locked: bool,
) -> AppResult<SessionProfileView> {
    let mut profile = storage(state.store.get_session_profile(session_id))?;
    if locked {
        if profile.in_scope.is_empty() {
            return Err(AppError::InvalidInput(
                "Add at least one in-scope asset before locking this session's Scope & ROE.".into(),
            ));
        }
        profile.scope_status = "locked".into();
        if profile.phase == "intake" {
            profile.phase = "recon".into();
        }
        profile.run_status = "idle".into();
        profile.locked_at = Some(profile.updated_at.clone());
        let _ = state.store.add_event(
            session_id,
            "info",
            "harness.scope_locked",
            &format!(
                "Scope locked ({} in-scope, {} out-of-scope, max {} rps) — autonomous harness ready",
                profile.in_scope.len(),
                profile.out_of_scope.len(),
                profile.max_rps
            ),
        );
    } else {
        // Safety rail: unlocking scope pauses any active harness loop immediately.
        state.runtime.pause(session_id);
        profile.scope_status = "unlocked".into();
        profile.run_status = "paused".into();
        profile.phase = "intake".into();
        let _ = state.store.add_event(
            session_id,
            "info",
            "harness.scope_unlocked",
            "Scope unlocked — returned to open discussion & brief intake",
        );
    }
    let saved = storage(state.store.save_session_profile(&profile))?;
    sync_goal_lock_for_profile(
        &state.store,
        session_id,
        &saved,
        if locked {
            "goal lock bound to locked session Scope & ROE"
        } else {
            "goal lock reset to unlocked discussion profile"
        },
    );
    Ok(saved)
}

pub fn session_harness_control(
    state: &AppState,
    session_id: &str,
    action: &str,
    phase: Option<String>,
) -> AppResult<SessionProfileView> {
    let mut profile = storage(state.store.get_session_profile(session_id))?;
    match action.trim().to_ascii_lowercase().as_str() {
        "pause" => {
            state.runtime.pause(session_id);
            profile.run_status = "paused".into();
            let _ = state
                .store
                .add_event(session_id, "info", "harness.paused", "Harness paused by operator");
        }
        "resume" => {
            if !profile.is_locked() {
                return Err(AppError::InvalidInput(
                    "Lock session Scope & ROE before resuming autonomous harness.".into(),
                ));
            }
            state.runtime.resume(session_id);
            profile.run_status = "running".into();
            let _ = state
                .store
                .add_event(session_id, "info", "harness.resumed", "Harness resumed by operator");
        }
        "stop" => {
            state.runtime.stop(session_id.to_string());
            profile.run_status = "stopped".into();
            let _ = state
                .store
                .add_event(session_id, "info", "harness.stopped", "Harness stopped by operator");
        }
        "set_phase" => {
            let requested = phase.as_deref().unwrap_or("");
            let valid = valid_phase(requested).ok_or_else(|| {
                AppError::InvalidInput(
                    "phase must be intake, recon, mapping, hypothesis, verification, or reporting"
                        .into(),
                )
            })?;
            if valid != "intake" && !profile.is_locked() {
                return Err(AppError::InvalidInput(
                    "Lock session Scope & ROE before advancing past intake.".into(),
                ));
            }
            profile.phase = valid.to_string();
            let _ = state.store.add_event(
                session_id,
                "info",
                "harness.phase_changed",
                &format!("Harness phase switched to {valid}"),
            );
        }
        other => {
            return Err(AppError::InvalidInput(format!(
                "unknown harness action '{other}'; expected pause, resume, stop, or set_phase"
            )));
        }
    }
    storage(state.store.save_session_profile(&profile))
}

/// Stage 1 read-only public program brief importer. Accepts pasted policy text
/// or fetches a public http/https program page using `HttpRequestTool` (with
/// public-IP DNS pinning and GET-only restriction), parses in-scope/out-of-scope
/// and ROE rules, and updates the session's unlocked intake profile.
pub async fn session_import_brief(
    state: &AppState,
    session_id: &str,
    input: BriefImportInput,
) -> AppResult<BriefImportResult> {
    let url_clean = input
        .url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let raw_clean = input
        .raw_text
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);

    let (source_text, _fetched_from_url) = if let Some(raw) = raw_clean {
        let clean = crate::runtime::inspect_brief_response(None, &raw)
            .map_err(|(_, _, msg)| AppError::InvalidInput(msg))?;
        (clean, false)
    } else if let Some(ref url) = url_clean {
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(AppError::InvalidInput(
                "Program brief URL must start with http:// or https://".into(),
            ));
        }
        let net_cfg = state
            .config
            .lock()
            .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?
            .network
            .clone();
        let fetcher = HttpRequestTool::with_options(ToolOptions {
            scope_in: Vec::new(),
            scope_out: Vec::new(),
            require_explicit_scope: false,
            allowed_methods: Some(vec!["GET".into()]),
            max_rps: Some(2),
            allow_network_write: false,
            trusted_local_targets: net_cfg.trusted_local_targets,
            allow_proxy: net_cfg.allow_proxy,
            proxy_url: net_cfg.proxy_url,
            ..Default::default()
        });
        let result = fetcher
            .run(serde_json::json!({
                "url": url,
                "method": "GET",
                "headers": { "Accept": "text/html, text/plain;q=0.9" }
            }))
            .await
            .map_err(|error| AppError::InvalidInput(format!("brief fetch failed: {error}")))?;
        if !result.ok {
            return Err(AppError::InvalidInput(format!(
                "brief fetch failed: {}",
                redact(&result.output)
            )));
        }
        let raw_response = result
            .structured
            .as_ref()
            .and_then(|v| v.get("capture"))
            .and_then(|c| c.get("response"))
            .and_then(|r| r.as_str())
            .map(str::to_string)
            .unwrap_or(result.output);
        let body = crate::runtime::inspect_brief_response(result.structured.as_ref(), &raw_response)
            .map_err(|(_, _, msg)| AppError::InvalidInput(msg))?;
        (body, true)
    } else {
        return Err(AppError::InvalidInput(
            "Provide either a public program URL or brief text to import.".into(),
        ));
    };

    let url_ref = url_clean.as_deref().unwrap_or("https://program.local/");
    let plain_text = bugfound_engagement::brief_plain_text(&source_text);
    let extracted = bugfound_engagement::extract_profile_from_text(&source_text, url_ref);
    let roe = bugfound_engagement::parse_roe(&plain_text);

    let mut profile = storage(state.store.get_session_profile(session_id))?;
    if !extracted.engagement.trim().is_empty() && extracted.engagement != "unknown engagement" {
        profile.program_name = extracted.engagement.clone();
    }
    if let Some(url) = url_clean {
        profile.program_url = url;
    }
    if !extracted.scope.in_scope.is_empty() {
        profile.in_scope = clean_list(extracted.scope.in_scope.clone());
    }
    if !extracted.scope.out_of_scope.is_empty() {
        profile.out_of_scope = clean_list(extracted.scope.out_of_scope.clone());
    }
    if let Some(rps) = roe.max_rps {
        profile.max_rps = rps.clamp(1, 30);
    }
    let mut notes = Vec::new();
    if let Some(note) = extracted.notes.as_deref() {
        if !note.trim().is_empty() {
            notes.push(note.trim().to_string());
        }
    }
    for rule in extracted.reporting_rules.iter().take(6) {
        notes.push(rule.clone());
    }
    if !notes.is_empty() {
        profile.roe_notes = notes.join("\n");
    }
    let saved = storage(state.store.save_session_profile(&profile))?;
    let summary = format!(
        "Imported brief for {}: {} in-scope, {} out-of-scope, {} reporting rules.",
        if saved.program_name.is_empty() {
            "program"
        } else {
            &saved.program_name
        },
        saved.in_scope.len(),
        saved.out_of_scope.len(),
        extracted.reporting_rules.len()
    );
    let _ = state
        .store
        .add_event(session_id, "info", "harness.brief_imported", &summary);

    Ok(BriefImportResult {
        profile: saved,
        summary,
        reporting_rules: extracted.reporting_rules,
        fetched_from_url: _fetched_from_url,
    })
}

pub fn evidence_list(
    state: &AppState,
    session_id: &str,
    limit: usize,
) -> AppResult<Vec<EvidenceCaptureView>> {
    storage(state.store.list_evidence_captures(session_id, limit.clamp(1, 200)))
}

pub fn evidence_diffs_list(
    state: &AppState,
    session_id: &str,
    limit: usize,
) -> AppResult<Vec<EvidenceDiffView>> {
    storage(state.store.list_evidence_diffs(session_id, limit.clamp(1, 100)))
}

pub fn evidence_bind_finding(
    state: &AppState,
    session_id: &str,
    capture_id: &str,
    finding_id: &str,
) -> AppResult<()> {
    storage(state.store.bind_evidence_to_finding(session_id, capture_id, finding_id))
}

/// Execute a scoped HTTP replay bounded strictly by the session's locked
/// Scope & ROE profile, record the authoritative capture into the Evidence
/// Vault, and compute a structured differential comparison when a baseline
/// capture ID is supplied.
pub async fn evidence_replay(
    state: &AppState,
    session_id: &str,
    req: ReplayRequestInput,
) -> AppResult<ReplayResultView> {
    let profile = storage(state.store.get_session_profile(session_id))?;
    if !profile.is_locked() {
        return Err(AppError::InvalidInput(
            "Lock this session's Scope & ROE before running HTTP replay.".into(),
        ));
    }
    let method = req.method.trim().to_ascii_uppercase();
    if method.is_empty() {
        return Err(AppError::InvalidInput("HTTP method is required.".into()));
    }
    if !profile.allowed_methods.is_empty()
        && !profile
            .allowed_methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&method))
    {
        return Err(AppError::InvalidInput(format!(
            "HTTP method '{method}' is not permitted by this session's ROE (allowed: {}).",
            profile.allowed_methods.join(", ")
        )));
    }
    if !bugfound_tools::scope_target_allowed(&req.url, &profile.in_scope, &profile.out_of_scope) {
        return Err(AppError::InvalidInput(format!(
            "Replay target '{}' is outside this session's locked scope or explicitly excluded.",
            redact(&req.url)
        )));
    }

    let baseline_capture = match req.baseline_capture_id.as_deref() {
        Some(id) if !id.trim().is_empty() => storage(state.store.get_evidence_capture(session_id, id))?,
        _ => None,
    };

    let config = state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))?
        .clone();
    let replay_tool = HttpReplayTool {
        http: HttpRequestTool::with_options(ToolOptions {
            scope_in: profile.in_scope.clone(),
            scope_out: profile.out_of_scope.clone(),
            require_explicit_scope: true,
            allowed_methods: Some(profile.allowed_methods.clone()),
            max_rps: Some(profile.max_rps.max(1)),
            allow_network_write: profile.allow_network_write,
            trusted_local_targets: config.network.trusted_local_targets.clone(),
            allow_proxy: config.network.allow_proxy,
            proxy_url: config.network.proxy_url.clone(),
            ..Default::default()
        }),
    };

    let started = std::time::Instant::now();
    let mut payload = serde_json::json!({
        "url": req.url,
        "method": method,
        "headers": req.headers,
    });
    if let Some(body) = req.body.as_deref() {
        payload["body"] = serde_json::Value::String(body.to_string());
    }
    if let Some(ref baseline) = baseline_capture {
        payload["parent_capture_id"] = serde_json::Value::String(baseline.id.clone());
        payload["baseline_response"] =
            serde_json::Value::String(baseline.response_redacted.clone());
    }

    let tool_result = replay_tool
        .run(payload)
        .await
        .map_err(|error| AppError::InvalidInput(redact(&format!("replay failed: {error}"))))?;
    let latency_ms = started.elapsed().as_millis() as u64;

    let (raw_request, raw_response, canary) = tool_result
        .structured
        .as_ref()
        .and_then(bugfound_tools::capture_from_structured)
        .unwrap_or_else(|| (format!("{method} {}", req.url), tool_result.output.clone(), String::new()));

    let status_code = tool_result
        .structured
        .as_ref()
        .and_then(|v| v.get("status").and_then(|s| s.as_u64()))
        .unwrap_or(0)
        .min(u16::MAX as u64) as u16;
    let headers_json = tool_result
        .structured
        .as_ref()
        .and_then(|v| v.get("headers"))
        .map(|h| h.to_string())
        .unwrap_or_else(|| "{}".into());

    let scrub = |text: &str| {
        if canary.is_empty() {
            bugfound_tools::redact_canary_text(text)
        } else {
            bugfound_tools::redact_canary_text(&text.replace(&canary, bugfound_tools::REDACTED_CANARY))
        }
    };

    let capture = storage(state.store.record_evidence_capture(&bugfound_store::EvidenceCapture {
        id: String::new(),
        session_id: session_id.to_string(),
        parent_capture_id: baseline_capture.as_ref().map(|c| c.id.clone()),
        source_tool: "http_replay".into(),
        method,
        url: req.url,
        status_code,
        latency_ms,
        request_redacted: scrub(&raw_request),
        response_redacted: scrub(&raw_response),
        headers_json,
        sha256_digest: String::new(),
        finding_id: None,
        created_at: String::new(),
    }))?;

    let diff = if let Some(baseline) = baseline_capture {
        let diff_res = HttpDiffTool
            .run(serde_json::json!({
                "a": baseline.response_redacted,
                "b": capture.response_redacted,
                "max_lines": 60
            }))
            .await
            .ok();
        let structured = diff_res.and_then(|r| r.structured);
        let status_a = Some(baseline.status_code);
        let status_b = Some(capture.status_code);
        let length_delta = structured
            .as_ref()
            .and_then(|v| v.get("length_delta").and_then(|n| n.as_i64()))
            .unwrap_or(capture.response_redacted.len() as i64 - baseline.response_redacted.len() as i64);
        let variant_count = structured
            .as_ref()
            .and_then(|v| v.get("variant_count").and_then(|n| n.as_u64()))
            .unwrap_or(0) as usize;
        let invariant_count = structured
            .as_ref()
            .and_then(|v| v.get("invariant_count").and_then(|n| n.as_u64()))
            .unwrap_or(0) as usize;
        let extract_lines = |key: &str| -> Vec<String> {
            structured
                .as_ref()
                .and_then(|v| v.get(key).and_then(|arr| arr.as_array()))
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.as_str().map(redact))
                        .collect()
                })
                .unwrap_or_default()
        };
        let added_lines = extract_lines("added");
        let removed_lines = extract_lines("removed");
        let mut signals = Vec::new();
        if status_a != status_b {
            signals.push(format!(
                "Status changed: {} -> {}",
                baseline.status_code, capture.status_code
            ));
        }
        if length_delta.abs() >= 128 {
            signals.push(format!("Response length delta: {:+} bytes", length_delta));
        }
        if variant_count > 0 {
            signals.push(format!("{variant_count} variant lines detected"));
        }
        let saved_diff = storage(state.store.record_evidence_diff(&bugfound_store::EvidenceDiff {
            id: String::new(),
            session_id: session_id.to_string(),
            baseline_capture_id: baseline.id,
            replay_capture_id: capture.id.clone(),
            status_a,
            status_b,
            length_delta,
            variant_count,
            invariant_count,
            added_lines,
            removed_lines,
            signals,
            created_at: String::new(),
        }))?;
        Some(saved_diff)
    } else {
        None
    };

    Ok(ReplayResultView { capture, diff })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::runtime::RuntimeHandle;
    use bugfound_store::Store;
    use std::path::PathBuf;
    use std::sync::Mutex;

    // SHA-256 of the exact bytes "abc".
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn test_state(store: Store) -> AppState {
        // S8: report_read confines paths to the configured workspace; point
        // it at the temp dir the report fixtures live in.
        let config = AppConfig {
            workspace: std::env::temp_dir().to_string_lossy().into_owned(),
            ..AppConfig::default()
        };
        AppState {
            config_path: PathBuf::from("bugfound.toml"),
            config: Mutex::new(config),
            store: store.clone(),
            startup_warnings: Vec::new(),
            runtime: RuntimeHandle::new(store),
        }
    }

    fn temp_report(name: &str, bytes: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bf-report-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let file = dir.join("report.md");
        std::fs::write(&file, bytes).expect("write report");
        file
    }

    #[test]
    fn report_read_accepts_bytes_matching_recorded_hash() {
        let file = temp_report("valid", b"abc");
        let store = Store::open(":memory:").expect("store");
        store
            .save_report(
                "eng-valid",
                "markdown",
                file.to_str().expect("utf8 path"),
                ABC_SHA256,
            )
            .expect("save report");

        let view = report_read(&test_state(store), "eng-valid").expect("read report");

        assert_eq!(view.text, "abc");
        assert!(view.path.contains("report.md"));
        let _ = std::fs::remove_dir_all(file.parent().expect("temp dir"));
    }

    #[test]
    fn report_read_rejects_tampered_bytes() {
        let file = temp_report("tampered", b"abcd");
        let store = Store::open(":memory:").expect("store");
        store
            .save_report(
                "eng-tampered",
                "markdown",
                file.to_str().expect("utf8 path"),
                ABC_SHA256,
            )
            .expect("save report");

        match report_read(&test_state(store), "eng-tampered") {
            Err(crate::dto::AppError::Storage(message)) => {
                assert_eq!(message, "report integrity check failed")
            }
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("tampered report must not be served"),
        }
        let _ = std::fs::remove_dir_all(file.parent().expect("temp dir"));
    }
}
