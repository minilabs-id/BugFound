//! Scope & ROE profile, harness lifecycle, brief import, and the id-domain
//! helpers shared by the engagement/session read commands.

use crate::dto::{
    AppError, AppResult, AuditEventView, BriefImportInput, BriefImportResult, InvestigationView,
    ReportView, SessionProfilePatch, SessionProfileView,
};
use crate::AppState;
use bugfound_store::redact;
use bugfound_tools::{HttpRequestTool, Tool, ToolOptions};

pub(super) fn clean_list(items: Vec<String>) -> Vec<String> {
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

/// Runner goals carry `engagement_id=<id>` as a whitespace-delimited token.
fn engagement_from_goal(goal: &str) -> Option<String> {
    goal.split_whitespace()
        .find_map(|token| token.strip_prefix("engagement_id="))
        .map(str::to_string)
        .filter(|id| !id.is_empty())
}

/// Resolve the id the UI received to the engagement that owns it. A raw
/// engagement id is returned unchanged; a session id maps to the engagement
/// started from it (when there is one).
fn resolve_engagement_id(state: &AppState, id: &str) -> AppResult<String> {
    let Some(session) = super::storage(state.store.get_session(id))? else {
        return Ok(id.to_string());
    };
    let Some(engagement_id) = engagement_from_goal(&session.goal) else {
        return Ok(id.to_string());
    };
    if super::storage(state.store.get_engagement(&engagement_id))?.is_none() {
        return Ok(id.to_string());
    }
    Ok(engagement_id)
}

/// Inverse of [`resolve_engagement_id`], for session-scoped reads.
fn resolve_session_id(state: &AppState, id: &str) -> AppResult<String> {
    if super::storage(state.store.get_session(id))?.is_some() {
        return Ok(id.to_string());
    }
    let marker = format!("engagement_id={id}");
    let owner = super::storage(state.store.list_sessions_with_marker(&marker, 500))?
        .into_iter()
        .find(|session| engagement_from_goal(&session.goal).as_deref() == Some(id))
        .map(|session| session.id);
    Ok(owner.unwrap_or_else(|| id.to_string()))
}

pub fn investigation_view(
    state: &AppState,
    engagement_id: &str,
) -> AppResult<Option<InvestigationView>> {
    let engagement_id = resolve_engagement_id(state, engagement_id)?;
    let Some(row) = super::storage(state.store.get_investigation_state(&engagement_id))? else {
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
        engagement_id,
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

/// Audit trail for either id domain: engagement-scoped investigation events, or
/// the durable per-session event log. The UI only knows session ids, so the
/// session path has to work.
pub fn audit_events(
    state: &AppState,
    engagement_id: &str,
    limit: usize,
) -> AppResult<Vec<AuditEventView>> {
    // M3: the webview-supplied limit is clamped — an unbounded value would
    // load and serialize the whole table across IPC (local DoS).
    let limit = limit.clamp(1, 500);
    let engagement_id = resolve_engagement_id(state, engagement_id)?;
    let events = super::storage(state.store.list_investigation_events(&engagement_id, limit))?;
    if !events.is_empty() {
        return Ok(events
            .into_iter()
            .map(|event| AuditEventView {
                kind: event.kind,
                actor: event.actor,
                step_id: event.step_id,
                payload_json: redact(&event.payload_json),
            })
            .collect());
    }
    // Session domain: the durable per-session event log.
    let session_id = resolve_session_id(state, &engagement_id)?;
    let session_events = super::storage(state.store.list_events(&session_id, limit))?;
    Ok(session_events
        .into_iter()
        .map(|event| AuditEventView {
            kind: event.kind,
            actor: "session".into(),
            step_id: String::new(),
            payload_json: redact(&format!("{}: {}", event.level, event.message)),
        })
        .collect())
}

pub fn report_read(state: &AppState, engagement_id: &str) -> AppResult<ReportView> {
    // E13: verify the exact on-disk bytes against the recorded digest *before*
    // any redaction or projection. `latest_report_path` remains a thin wrapper
    // over `latest_report` for callers that only need the location.
    let engagement_id = resolve_engagement_id(state, engagement_id)?;
    let record = super::storage(state.store.latest_report(&engagement_id))?.ok_or_else(|| {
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

pub fn session_profile_get(state: &AppState, session_id: &str) -> AppResult<SessionProfileView> {
    super::storage(state.store.get_session_profile(session_id))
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

/// The authorization scope a session actually runs under: a locked per-session
/// profile wins; an unlocked discussion profile keeps the legacy global scope
/// so the goal lock and the chat runner always agree.
pub(crate) fn effective_scope_for_profile(
    config_scope: &bugfound_policy::ScopeConfig,
    profile: &bugfound_store::SessionProfile,
) -> bugfound_policy::ScopeConfig {
    if profile.is_locked() {
        scope_config_from_profile(profile)
    } else {
        config_scope.clone()
    }
}

pub(crate) fn sync_goal_lock_for_profile(
    state: &AppState,
    session_id: &str,
    profile: &bugfound_store::SessionProfile,
    reason: &str,
) {
    let has_lock = state
        .store
        .get_goal_lock(session_id)
        .ok()
        .flatten()
        .is_some();
    if profile.is_locked() || has_lock {
        let config_scope = state
            .config
            .lock()
            .map(|config| config.scope.clone())
            .unwrap_or_default();
        let scope = effective_scope_for_profile(&config_scope, profile);
        let _ = bugfound_core::sync_session_goal_lock(&state.store, session_id, &scope, reason);
    }
}

pub fn session_profile_save(
    state: &AppState,
    session_id: &str,
    patch: SessionProfilePatch,
) -> AppResult<SessionProfileView> {
    let mut profile = super::storage(state.store.get_session_profile(session_id))?;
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
    let saved = super::storage(state.store.save_session_profile(&profile))?;
    sync_goal_lock_for_profile(
        state,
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
    let mut profile = super::storage(state.store.get_session_profile(session_id))?;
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
    let saved = super::storage(state.store.save_session_profile(&profile))?;
    sync_goal_lock_for_profile(
        state,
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
    let mut profile = super::storage(state.store.get_session_profile(session_id))?;
    match action.trim().to_ascii_lowercase().as_str() {
        "pause" => {
            state.runtime.pause(session_id);
            profile.run_status = "paused".into();
            let _ = state.store.add_event(
                session_id,
                "info",
                "harness.paused",
                "Harness paused by operator",
            );
        }
        "resume" => {
            if !profile.is_locked() {
                return Err(AppError::InvalidInput(
                    "Lock session Scope & ROE before resuming autonomous harness.".into(),
                ));
            }
            state.runtime.resume(session_id);
            profile.run_status = "running".into();
            let _ = state.store.add_event(
                session_id,
                "info",
                "harness.resumed",
                "Harness resumed by operator",
            );
        }
        "stop" => {
            state.runtime.stop(session_id.to_string());
            profile.run_status = "stopped".into();
            let _ = state.store.add_event(
                session_id,
                "info",
                "harness.stopped",
                "Harness stopped by operator",
            );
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
    super::storage(state.store.save_session_profile(&profile))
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

    let (source_text, fetched_from_url) = if let Some(raw) = raw_clean {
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
        let body =
            crate::runtime::inspect_brief_response(result.structured.as_ref(), &raw_response)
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

    let mut profile = super::storage(state.store.get_session_profile(session_id))?;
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
    let saved = super::storage(state.store.save_session_profile(&profile))?;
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
    // The imported brief is now the session's Scope & ROE: keep the canonical
    // goal lock in step so later turns cannot run under a stale authorization.
    sync_goal_lock_for_profile(
        state,
        session_id,
        &saved,
        "goal lock synced after program brief import",
    );

    Ok(BriefImportResult {
        profile: saved,
        summary,
        reporting_rules: extracted.reporting_rules,
        fetched_from_url,
    })
}
