use bugfound_desktop_core::dto::{
    AppError, AppResult, AppSnapshot, ApprovalSummary, AuditEventView, BriefImportInput,
    BriefImportResult, BudgetStatus, EvidenceCaptureView, EvidenceDiffView, ExtendedSettingsInput,
    FindingSummary, InvestigationView, ProviderSaveInput, ProviderView, ReplayRequestInput,
    ReplayResultView, ReportView, SessionProfilePatch, SessionProfileView, SessionSummary,
    TimelineItem,
};
use bugfound_desktop_core::runtime::{RuntimeEvent, RuntimeStatus};
use bugfound_desktop_core::AppState;

/// Initial handshake. The webview calls this once on mount.
#[tauri::command]
fn app_ready(state: tauri::State<'_, AppState>) -> AppResult<AppSnapshot> {
    bugfound_desktop_core::commands::app_ready(&state)
}

#[tauri::command]
fn sessions_list(state: tauri::State<'_, AppState>) -> AppResult<Vec<SessionSummary>> {
    bugfound_desktop_core::commands::sessions_list(&state)
}

#[tauri::command]
fn session_history(
    state: tauri::State<'_, AppState>,
    session_id: String,
) -> AppResult<Vec<TimelineItem>> {
    bugfound_desktop_core::commands::session_history(&state, &session_id)
}

#[tauri::command]
fn budget_status(state: tauri::State<'_, AppState>, session: String) -> AppResult<BudgetStatus> {
    bugfound_desktop_core::commands::budget_status(&state, &session)
}

#[tauri::command]
fn mode_set(state: tauri::State<'_, AppState>, mode: String) -> AppResult<String> {
    bugfound_desktop_core::commands::mode_set(&state, mode)
}

#[tauri::command]
fn model_set(state: tauri::State<'_, AppState>, model: String) -> AppResult<String> {
    bugfound_desktop_core::commands::model_set(&state, model)
}

#[tauri::command]
fn approvals_list(
    state: tauri::State<'_, AppState>,
    session_id: String,
) -> AppResult<Vec<ApprovalSummary>> {
    bugfound_desktop_core::commands::approvals_list(&state, &session_id)
}

#[tauri::command]
fn findings_list(
    state: tauri::State<'_, AppState>,
    session_id: String,
) -> AppResult<Vec<FindingSummary>> {
    bugfound_desktop_core::commands::findings_list(&state, &session_id)
}

#[tauri::command]
fn investigation_view(
    state: tauri::State<'_, AppState>,
    engagement_id: String,
) -> AppResult<Option<InvestigationView>> {
    bugfound_desktop_core::commands::investigation_view(&state, &engagement_id)
}

#[tauri::command]
fn audit_events(
    state: tauri::State<'_, AppState>,
    engagement_id: String,
    limit: usize,
) -> AppResult<Vec<AuditEventView>> {
    bugfound_desktop_core::commands::audit_events(&state, &engagement_id, limit)
}

#[tauri::command]
fn report_read(state: tauri::State<'_, AppState>, engagement_id: String) -> AppResult<ReportView> {
    bugfound_desktop_core::commands::report_read(&state, &engagement_id)
}

fn event_bridge(
    channel: tauri::ipc::Channel<RuntimeEvent>,
) -> std::sync::mpsc::Sender<RuntimeEvent> {
    let (sender, receiver) = std::sync::mpsc::channel::<RuntimeEvent>();
    std::thread::spawn(move || {
        while let Ok(event) = receiver.recv() {
            let _ = channel.send(event);
        }
    });
    sender
}

#[tauri::command]
fn runtime_status(state: tauri::State<'_, AppState>) -> AppResult<RuntimeStatus> {
    Ok(state.runtime.status())
}

#[tauri::command]
fn runtime_chat(
    state: tauri::State<'_, AppState>,
    text: String,
    channel: tauri::ipc::Channel<RuntimeEvent>,
) -> AppResult<()> {
    let config = state
        .config
        .lock()
        .map_err(|error| AppError::Config(error.to_string()))?
        .clone();
    state.runtime.chat(config, text, event_bridge(channel));
    Ok(())
}

#[tauri::command]
fn runtime_chat_send(
    state: tauri::State<'_, AppState>,
    session: String,
    text: String,
    // Accepted for API compatibility with the webview, but deliberately NOT
    // used: the workspace is operator configuration and is confined by
    // `desktop-core::runtime::build_runner` via `AppConfig::workspace()`.
    cwd: Option<String>,
    channel: tauri::ipc::Channel<RuntimeEvent>,
) -> AppResult<()> {
    let _ = cwd;
    let config = state
        .config
        .lock()
        .map_err(|error| AppError::Config(error.to_string()))?
        .clone();
    state
        .runtime
        .chat_send(config, session, text, event_bridge(channel));
    Ok(())
}

#[tauri::command]
fn runtime_steer(
    state: tauri::State<'_, AppState>,
    session: String,
    text: String,
) -> AppResult<()> {
    state.runtime.steer(session, text);
    Ok(())
}

#[tauri::command]
fn runtime_stop(state: tauri::State<'_, AppState>, session: String) -> AppResult<()> {
    state.runtime.stop(session);
    Ok(())
}

#[tauri::command]
fn runtime_decide(
    state: tauri::State<'_, AppState>,
    session: String,
    decision: String,
    channel: tauri::ipc::Channel<RuntimeEvent>,
    approval_id: Option<String>,
) -> AppResult<()> {
    // A decision must target the card the operator clicked. The id is now
    // required (M1/T1) and is carried through the queue to the worker, which
    // re-validates it against the session's pending approval before
    // resuming — a queued decision can never land on a later park.
    let approval_id = approval_id
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| {
            AppError::InvalidInput("approval_id is required to decide an approval".into())
        })?;
    bugfound_desktop_core::commands::assert_pending_approval(&state, &session, &approval_id)?;
    let config = state
        .config
        .lock()
        .map_err(|error| AppError::Config(error.to_string()))?
        .clone();
    state.runtime.decide(
        config,
        session,
        decision,
        event_bridge(channel),
        Some(approval_id),
    );
    Ok(())
}

#[tauri::command]
fn pending_approvals(state: tauri::State<'_, AppState>) -> AppResult<Vec<ApprovalSummary>> {
    bugfound_desktop_core::commands::pending_approvals(&state)
}

/// Create an empty durable session immediately. The old flow only cleared UI
/// state, so a session existed only after the first message was sent.
#[tauri::command]
fn session_create(state: tauri::State<'_, AppState>) -> AppResult<String> {
    let session = state
        .store
        .create_session("Sesi baru")
        .map_err(|error| AppError::Storage(error.to_string()))?;
    Ok(session.id)
}

/// Delete a session (and all of its rows) from the local history. An active
/// turn is stopped first so no worker later writes back into a removed session.
#[tauri::command]
fn session_delete(state: tauri::State<'_, AppState>, session: String) -> AppResult<()> {
    state.runtime.stop(session.clone());
    state
        .store
        .delete_session(&session)
        .map_err(|error| AppError::Storage(error.to_string()))
}

/// Fetch the provider's model list so the operator can pick one instead of
/// relying on discovery (the first advertised model may be unusable).
#[tauri::command]
async fn models_list(
    state: tauri::State<'_, AppState>,
    base_url: Option<String>,
    api_key: Option<String>,
) -> AppResult<Vec<String>> {
    let config = state
        .config
        .lock()
        .map_err(|error| AppError::Config(error.to_string()))?
        .clone();
    // The Settings dialog passes the provider it is editing (possibly still
    // unsaved); everything else falls back to the persisted endpoint.
    let base_url = base_url
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| config.llm.base_url.clone());
    // Resolve the explicit draft key when provided; only fall back to the
    // persisted key when the renderer sent none (or left the field blank).
    // Resolving the stored key unconditionally would make a draft provider
    // unfetchable whenever the old stored key is missing or an unset env:VAR.
    let api_key = match api_key {
        Some(value) if !value.trim().is_empty() => {
            bugfound_desktop_core::config::resolve_api_key(value.trim())
                .map_err(|error| AppError::Config(error.to_string()))?
        }
        _ => bugfound_desktop_core::config::resolve_api_key(&config.llm.api_key)
            .map_err(|error| AppError::Config(error.to_string()))?,
    };
    let llm_config = bugfound_llm::LlmConfig {
        base_url,
        api_key,
        default_model: config.llm.default_model.clone(),
        fallback_models: config.llm.fallback_models.clone(),
        timeout_ms: config.llm.timeout_ms,
    };
    let client = bugfound_llm::LlmClient::new(llm_config)
        .map_err(|error| AppError::Config(error.to_string()))?;
    client
        .discover_models()
        .await
        .map_err(|error| AppError::Config(error.to_string()))
}

/// Persist operator LLM settings from the Settings dialog. Only the config
/// fields the UI exposes are changed; every other key is preserved by
/// `AppConfig::save`'s merge. The literal key stays on disk in the user config
/// and is never returned to the renderer or logged.
#[tauri::command]
fn settings_save(
    state: tauri::State<'_, AppState>,
    base_url: String,
    api_key: String,
    default_model: Option<String>,
) -> AppResult<()> {
    let mut api_key = api_key.trim().to_string();
    // Keep the stored key when the field is left empty so an env:VAR config
    // is never accidentally wiped by saving the dialog. A blank key is valid:
    // resolve_api_key() only runs when the LLM is actually used.
    if api_key.is_empty() {
        let existing = state
            .config
            .lock()
            .map_err(|error| AppError::Config(error.to_string()))?
            .llm
            .api_key
            .clone();
        api_key = existing;
    }
    let mut base_url = bugfound_llm::normalize_base_url(&base_url);
    if api_key.starts_with("sk-or-")
        && (base_url.is_empty()
            || base_url.eq_ignore_ascii_case("https://api.openai.com")
            || base_url.eq_ignore_ascii_case("https://api.openai.com/v1"))
    {
        base_url = "https://openrouter.ai/api/v1".to_string();
    }
    let model = default_model
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());

    let mut config = state
        .config
        .lock()
        .map_err(|error| AppError::Config(error.to_string()))?
        .clone();
    config.llm.base_url = base_url;
    config.llm.api_key = api_key;
    config.llm.default_model = model;
    config
        .validate_shape()
        .map_err(|error| AppError::Config(error.to_string()))?;
    config
        .save(&state.config_path)
        .map_err(|error| AppError::Config(error.to_string()))?;
    *state
        .config
        .lock()
        .map_err(|error| AppError::Config(error.to_string()))? = config;
    Ok(())
}

#[tauri::command]
fn settings_save_extended(
    state: tauri::State<'_, AppState>,
    update: ExtendedSettingsInput,
) -> AppResult<()> {
    bugfound_desktop_core::commands::settings_save_extended(&state, update)
}

#[tauri::command]
fn providers_list(state: tauri::State<'_, AppState>) -> AppResult<Vec<ProviderView>> {
    bugfound_desktop_core::commands::providers_list(&state)
}

#[tauri::command]
fn provider_save(
    state: tauri::State<'_, AppState>,
    input: ProviderSaveInput,
) -> AppResult<ProviderView> {
    bugfound_desktop_core::commands::provider_save(&state, input)
}

#[tauri::command]
fn provider_delete(state: tauri::State<'_, AppState>, id: String) -> AppResult<()> {
    bugfound_desktop_core::commands::provider_delete(&state, &id)
}

#[tauri::command]
fn provider_activate(state: tauri::State<'_, AppState>, id: String) -> AppResult<ProviderView> {
    bugfound_desktop_core::commands::provider_activate(&state, &id)
}

#[tauri::command]
fn engagement_start(
    state: tauri::State<'_, AppState>,
    url: String,
    cwd: String,
    channel: tauri::ipc::Channel<RuntimeEvent>,
) -> AppResult<()> {
    let config = state
        .config
        .lock()
        .map_err(|error| AppError::Config(error.to_string()))?
        .clone();
    state
        .runtime
        .engagement_start(config, url, cwd, event_bridge(channel));
    Ok(())
}

#[tauri::command]
fn session_profile_get(
    state: tauri::State<'_, AppState>,
    session_id: String,
) -> AppResult<SessionProfileView> {
    bugfound_desktop_core::commands::session_profile_get(&state, &session_id)
}

#[tauri::command]
fn session_profile_save(
    state: tauri::State<'_, AppState>,
    session_id: String,
    patch: SessionProfilePatch,
) -> AppResult<SessionProfileView> {
    bugfound_desktop_core::commands::session_profile_save(&state, &session_id, patch)
}

#[tauri::command]
fn session_scope_lock(
    state: tauri::State<'_, AppState>,
    session_id: String,
    locked: bool,
) -> AppResult<SessionProfileView> {
    bugfound_desktop_core::commands::session_scope_lock(&state, &session_id, locked)
}

#[tauri::command]
fn session_harness_control(
    state: tauri::State<'_, AppState>,
    session_id: String,
    action: String,
    phase: Option<String>,
) -> AppResult<SessionProfileView> {
    bugfound_desktop_core::commands::session_harness_control(&state, &session_id, &action, phase)
}

#[tauri::command]
async fn session_import_brief(
    state: tauri::State<'_, AppState>,
    session_id: String,
    input: BriefImportInput,
) -> AppResult<BriefImportResult> {
    bugfound_desktop_core::commands::session_import_brief(&state, &session_id, input).await
}

#[tauri::command]
fn evidence_list(
    state: tauri::State<'_, AppState>,
    session_id: String,
    limit: Option<usize>,
) -> AppResult<Vec<EvidenceCaptureView>> {
    bugfound_desktop_core::commands::evidence_list(&state, &session_id, limit.unwrap_or(50))
}

#[tauri::command]
fn evidence_diffs_list(
    state: tauri::State<'_, AppState>,
    session_id: String,
    limit: Option<usize>,
) -> AppResult<Vec<EvidenceDiffView>> {
    bugfound_desktop_core::commands::evidence_diffs_list(&state, &session_id, limit.unwrap_or(30))
}

#[tauri::command]
async fn evidence_replay(
    state: tauri::State<'_, AppState>,
    session_id: String,
    req: ReplayRequestInput,
) -> AppResult<ReplayResultView> {
    bugfound_desktop_core::commands::evidence_replay(&state, &session_id, req).await
}

#[tauri::command]
fn evidence_bind_finding(
    state: tauri::State<'_, AppState>,
    session_id: String,
    capture_id: String,
    finding_id: String,
) -> AppResult<()> {
    bugfound_desktop_core::commands::evidence_bind_finding(
        &state,
        &session_id,
        &capture_id,
        &finding_id,
    )
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = AppState::load();
    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            app_ready,
            sessions_list,
            session_history,
            budget_status,
            mode_set,
            model_set,
            approvals_list,
            findings_list,
            investigation_view,
            audit_events,
            report_read,
            runtime_status,
            runtime_chat,
            runtime_chat_send,
            runtime_steer,
            runtime_stop,
            runtime_decide,
            pending_approvals,
            engagement_start,
            settings_save,
            settings_save_extended,
            providers_list,
            provider_save,
            provider_delete,
            provider_activate,
            models_list,
            session_delete,
            session_create,
            session_profile_get,
            session_profile_save,
            session_scope_lock,
            session_harness_control,
            session_import_brief,
            evidence_list,
            evidence_diffs_list,
            evidence_bind_finding,
            evidence_replay
        ])
        .run(tauri::generate_context!())
        .expect("error while running BugFound");
}

/// Compile-time check that the error type crossing IPC stays serializable.
const _: fn() = || {
    fn assert_serialize<T: serde::Serialize>() {}
    assert_serialize::<AppError>();
};
