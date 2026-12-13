//! Evidence Vault commands: list captures, list diffs, bind a capture to a
//! finding, and the scoped replay that records an authoritative capture.

use crate::dto::{
    AppError, AppResult, EvidenceCaptureView, EvidenceDiffView, ReplayRequestInput,
    ReplayResultView,
};
use crate::AppState;
use bugfound_store::redact;
use bugfound_tools::{HttpDiffTool, HttpReplayTool, HttpRequestTool, Tool, ToolOptions};

pub fn evidence_list(
    state: &AppState,
    session_id: &str,
    limit: usize,
) -> AppResult<Vec<EvidenceCaptureView>> {
    super::storage(
        state
            .store
            .list_evidence_captures(session_id, limit.clamp(1, 200)),
    )
}

pub fn evidence_diffs_list(
    state: &AppState,
    session_id: &str,
    limit: usize,
) -> AppResult<Vec<EvidenceDiffView>> {
    super::storage(
        state
            .store
            .list_evidence_diffs(session_id, limit.clamp(1, 100)),
    )
}

pub fn evidence_bind_finding(
    state: &AppState,
    session_id: &str,
    capture_id: &str,
    finding_id: &str,
) -> AppResult<()> {
    super::storage(
        state
            .store
            .bind_evidence_to_finding(session_id, capture_id, finding_id),
    )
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
    let profile = super::storage(state.store.get_session_profile(session_id))?;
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
        Some(id) if !id.trim().is_empty() => {
            super::storage(state.store.get_evidence_capture(session_id, id))?
        }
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

    // Captured before `req.url` is moved into the payload/record below.
    let request_url = req.url.clone();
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
        .unwrap_or_else(|| {
            (
                format!("{method} {request_url}"),
                tool_result.output.clone(),
                String::new(),
            )
        });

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
            bugfound_tools::redact_canary_text(
                &text.replace(&canary, bugfound_tools::REDACTED_CANARY),
            )
        }
    };

    let capture = super::storage(state.store.record_evidence_capture(
        &bugfound_store::EvidenceCapture {
            id: String::new(),
            session_id: session_id.to_string(),
            parent_capture_id: baseline_capture.as_ref().map(|c| c.id.clone()),
            source_tool: "http_replay".into(),
            method,
            url: request_url,
            status_code,
            latency_ms,
            request_redacted: scrub(&raw_request),
            response_redacted: scrub(&raw_response),
            headers_json,
            sha256_digest: String::new(),
            finding_id: None,
            created_at: String::new(),
        },
    ))?;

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
            .unwrap_or(
                capture.response_redacted.len() as i64 - baseline.response_redacted.len() as i64,
            );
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
        let saved_diff = super::storage(state.store.record_evidence_diff(
            &bugfound_store::EvidenceDiff {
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
            },
        ))?;
        Some(saved_diff)
    } else {
        None
    };

    Ok(ReplayResultView { capture, diff })
}
