//! Chat-native bug bounty agent layer.
//!
//! Adds two host-owned tools on top of the generic tool registry:
//! * `program_brief` — read a public program policy page (GET-only, public-IP
//!   pinned) or pasted policy text before a session has any scope. It only
//!   extracts a proposal; it never authorizes network access to the target.
//! * `session_scope` — request an operator-approved lock of the session's
//!   Scope & ROE profile. The kernel forces an approval card for this tool in
//!   every mode, and [`ChatBountyDomain`] persists the approved profile and
//!   re-binds the v2 goal lock.
//!
//! The same domain adapter supplies a full bug-bounty operating prompt so the
//! chat model can run intake → recon → testing → findings → report without
//! requiring the operator to leave the chat.

use async_trait::async_trait;
use bugfound_core::sync_session_goal_lock;
use bugfound_kernel_traits::{
    digest_goal_and_context, GoalLock, ProgressObserver, PromptContributor, ToolResultSink,
};
use bugfound_policy::ScopeConfig;
use bugfound_store::{SessionProfile, Store};
use bugfound_tools::{
    HttpRequestTool, Tool, ToolOptions, ToolResult, ToolSpec, PROGRAM_BRIEF_TOOL,
    SESSION_SCOPE_TOOL,
};
use serde_json::{json, Value};

const WRITE_METHODS: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];
const ALLOWED_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
const DEFAULT_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS"];

fn text_field(input: &Value, key: &str) -> String {
    input
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string()
}

fn clean_list(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim().to_string();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == &trimmed) {
            out.push(trimmed);
        }
    }
    out
}

fn string_list(input: &Value, key: &str) -> Vec<String> {
    input
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push_str("\n… (truncated)");
    out
}

/// Requests an operator-approved lock of the session's Scope & ROE.
///
/// `run` only validates and echoes the structured payload. The actual profile
/// write and goal-lock sync happen in [`ChatBountyDomain::on_tool_result`]
/// after the kernel has executed the human-approved call.
pub struct ChatScopeTool;

#[async_trait]
impl Tool for ChatScopeTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: SESSION_SCOPE_TOOL.into(),
            description: "Lock this session's Scope & ROE from chat after the operator approves. Use program_brief first to read the program policy, then pass the program name/URL, in_scope, out_of_scope, allowed_methods, max_rps, allow_network_write, and roe_notes. This tool ALWAYS requires explicit operator approval, even in full_auto mode. After it succeeds, end the turn and tell the operator the scope is locked so they can say 'lanjut' to refresh the chat policy for this scope.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["set"], "description": "set = lock the provided Scope & ROE"},
                    "program_name": {"type": "string"},
                    "program_url": {"type": "string"},
                    "platform": {"type": "string", "enum": ["generic", "hackerone", "bugcrowd", "intigriti"]},
                    "tlp_label": {"type": "string"},
                    "in_scope": {"type": "array", "items": {"type": "string"}, "description": "Explicit in-scope hosts/domains/wildcards/URLs"},
                    "out_of_scope": {"type": "array", "items": {"type": "string"}},
                    "allowed_methods": {"type": "array", "items": {"type": "string"}, "description": "HTTP methods allowed by ROE; defaults to GET/HEAD/OPTIONS"},
                    "max_rps": {"type": "integer", "minimum": 1, "maximum": 30},
                    "allow_network_write": {"type": "boolean", "description": "Only true when ROE explicitly permits state-changing requests"},
                    "roe_notes": {"type": "string", "description": "Concise ROE/reporting notes from the policy"}
                },
                "required": ["in_scope"]
            }),
            risk: "safe".into(),
        }
    }

    async fn run(&self, input: Value) -> anyhow::Result<ToolResult> {
        let action = text_field(&input, "action");
        if !action.is_empty() && action != "set" {
            anyhow::bail!("unsupported session_scope action '{action}'; use 'set'");
        }
        let in_scope = clean_list(string_list(&input, "in_scope"));
        if in_scope.is_empty() {
            anyhow::bail!("session_scope requires at least one in_scope target");
        }
        let out_of_scope = clean_list(string_list(&input, "out_of_scope"));
        let mut allowed_methods: Vec<String> = clean_list(
            string_list(&input, "allowed_methods")
                .into_iter()
                .map(|method| method.to_ascii_uppercase())
                .collect(),
        );
        if allowed_methods.is_empty() {
            allowed_methods = DEFAULT_METHODS.iter().map(|m| m.to_string()).collect();
        }
        if let Some(bad) = allowed_methods
            .iter()
            .find(|method| !ALLOWED_METHODS.contains(&method.as_str()))
        {
            anyhow::bail!(
                "unsupported HTTP method '{bad}'; expected one of {}",
                ALLOWED_METHODS.join(", ")
            );
        }

        let mut program_name = text_field(&input, "program_name");
        let program_url = text_field(&input, "program_url");
        let program_url_ok = program_url.is_empty()
            || program_url.starts_with("http://")
            || program_url.starts_with("https://");
        if !program_url_ok {
            anyhow::bail!("program_url must start with http:// or https://");
        }
        if program_name.is_empty() {
            program_name = in_scope[0].clone();
        }
        let platform_raw = text_field(&input, "platform").to_ascii_lowercase();
        let platform = if matches!(
            platform_raw.as_str(),
            "generic" | "hackerone" | "bugcrowd" | "intigriti"
        ) {
            platform_raw
        } else {
            "generic".to_string()
        };
        let tlp_label = {
            let raw = text_field(&input, "tlp_label");
            if raw.is_empty() {
                "TLP:CLEAR".to_string()
            } else {
                raw
            }
        };
        let max_rps = input
            .get("max_rps")
            .and_then(Value::as_u64)
            .map(|value| value.clamp(1, 30) as u32)
            .unwrap_or(5);
        let allow_network_write = input
            .get("allow_network_write")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_write_method = allowed_methods
            .iter()
            .any(|method| WRITE_METHODS.contains(&method.as_str()));
        let roe_notes = {
            let raw = text_field(&input, "roe_notes");
            if raw.is_empty() {
                "Scope & ROE locked via chat with explicit operator approval.".to_string()
            } else {
                raw
            }
        };

        let scope = json!({
            "program_name": program_name,
            "program_url": program_url,
            "platform": platform,
            "tlp_label": tlp_label,
            "in_scope": in_scope,
            "out_of_scope": out_of_scope,
            "allowed_methods": allowed_methods,
            "max_rps": max_rps,
            "allow_network_write": allow_network_write,
            "roe_notes": roe_notes,
        });
        let output = format!(
            "Scope & ROE proposal ready: {} in-scope, {} out-of-scope, methods [{}], max {} rps, write={}. \
             This change requires explicit operator approval. Once approved, the profile is saved and locked; \
             end this turn and ask the operator to say 'lanjut' so the refreshed chat policy applies.",
            scope["in_scope"].as_array().map(Vec::len).unwrap_or(0),
            scope["out_of_scope"].as_array().map(Vec::len).unwrap_or(0),
            scope["allowed_methods"]
                .as_array()
                .map(|items| items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", "))
                .unwrap_or_default(),
            scope["max_rps"].as_u64().unwrap_or(5),
            if has_write_method && allow_network_write {
                "enabled"
            } else {
                "disabled"
            }
        );
        Ok(ToolResult {
            ok: true,
            output,
            structured: Some(json!({"ok": true, "scope": scope})),
        })
    }
}

/// Public program brief/policy reader usable before scope is locked.
pub struct ProgramBriefTool;

#[async_trait]
impl Tool for ProgramBriefTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: PROGRAM_BRIEF_TOOL.into(),
            description: "Read a public bug bounty program brief/policy before a session scope is locked. Pass either a public http(s) `url` (GET-only, public-IP pinned, no credentials) or pasted `raw_text`. Returns extracted program name, in_scope, out_of_scope, max_rps, and reporting/ROE notes as a proposal to pass to session_scope. Does not authorize scanning the target.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Public program policy URL (http/https)"},
                    "raw_text": {"type": "string", "description": "Pasted policy/brief text (use when the operator pastes scope rules in chat)"}
                }
            }),
            risk: "network".into(),
        }
    }

    async fn run(&self, input: Value) -> anyhow::Result<ToolResult> {
        let url_clean = text_field(&input, "url");
        let raw_clean = text_field(&input, "raw_text");
        let (source_text, fetched_from_url, url_ref) = if !raw_clean.is_empty() {
            let clean = crate::runtime::inspect_brief_response(None, &raw_clean)
                .map_err(|(_, _, message)| anyhow::anyhow!(message))?;
            (clean, false, "https://program.local/".to_string())
        } else if !url_clean.is_empty() {
            if !(url_clean.starts_with("https://") || url_clean.starts_with("http://")) {
                anyhow::bail!("brief URL must start with http:// or https://");
            }
            let fetcher = HttpRequestTool::with_options(ToolOptions {
                scope_in: Vec::new(),
                scope_out: Vec::new(),
                require_explicit_scope: false,
                allowed_methods: Some(vec!["GET".into()]),
                max_rps: Some(2),
                allow_network_write: false,
                allow_proxy: false,
                ..Default::default()
            });
            let result = fetcher
                .run(json!({
                    "url": url_clean,
                    "method": "GET",
                    "headers": { "Accept": "text/html, text/plain;q=0.9" }
                }))
                .await
                .map_err(|error| anyhow::anyhow!("brief fetch failed: {error}"))?;
            if !result.ok {
                anyhow::bail!(
                    "brief fetch failed: {}",
                    clip(&bugfound_tools::redact(&result.output), 1200)
                );
            }
            let raw_response = result
                .structured
                .as_ref()
                .and_then(|value| value.get("capture"))
                .and_then(|capture| capture.get("response"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or(result.output);
            let body =
                crate::runtime::inspect_brief_response(result.structured.as_ref(), &raw_response)
                    .map_err(|(_, _, message)| anyhow::anyhow!(message))?;
            (body, true, url_clean.clone())
        } else {
            anyhow::bail!("provide either a public program `url` or pasted `raw_text`");
        };

        let plain_text = bugfound_engagement::brief_plain_text(&source_text);
        let extracted = bugfound_engagement::extract_profile_from_text(&source_text, &url_ref);
        let roe = bugfound_engagement::parse_roe(&plain_text);
        let in_scope = clean_list(extracted.scope.in_scope.clone());
        let out_of_scope = clean_list(extracted.scope.out_of_scope.clone());
        let mut notes = Vec::new();
        if let Some(note) = extracted.notes.as_deref() {
            if !note.trim().is_empty() {
                notes.push(note.trim().to_string());
            }
        }
        for rule in extracted.reporting_rules.iter().take(6) {
            notes.push(rule.clone());
        }
        if let Some(rps) = roe.max_rps {
            notes.push(format!("max_rps={}", rps.clamp(1, 30)));
        }
        let program_name = if extracted.engagement.trim().is_empty() {
            String::new()
        } else {
            extracted.engagement.trim().to_string()
        };

        let summary = format!(
            "Program brief {} ({}{}):\nProgram: {}\nIn scope ({}): {}\nOut of scope ({}): {}\nReporting/ROE notes:\n{}",
            if fetched_from_url { "fetched" } else { "parsed" },
            if fetched_from_url { "URL " } else { "pasted text" },
            if fetched_from_url { url_ref.as_str() } else { "" },
            if program_name.is_empty() {
                "(not detected)"
            } else {
                program_name.as_str()
            },
            in_scope.len(),
            if in_scope.is_empty() {
                "(none detected — ask operator to confirm explicitly)".to_string()
            } else {
                in_scope.join(", ")
            },
            out_of_scope.len(),
            if out_of_scope.is_empty() {
                "(none detected)".to_string()
            } else {
                out_of_scope.join(", ")
            },
            if notes.is_empty() {
                "(none detected)".to_string()
            } else {
                notes.join("\n- ")
            }
        );
        let structured = json!({
            "ok": true,
            "fetched_from_url": fetched_from_url,
            "program_name": program_name,
            "program_url": if fetched_from_url { url_ref } else { String::new() },
            "in_scope": in_scope,
            "out_of_scope": out_of_scope,
            "max_rps": roe.max_rps.map(|value| value.clamp(1, 30)),
            "reporting_rules": extracted.reporting_rules,
            "notes": notes.join("\n"),
        });
        Ok(ToolResult {
            ok: true,
            output: clip(&summary, 6000),
            structured: Some(structured),
        })
    }
}

/// Domain adapter for chat sessions: rich bug-bounty prompt plus persistence of
/// operator-approved Scope & ROE changes.
pub struct ChatBountyDomain {
    prompt: String,
}

impl ChatBountyDomain {
    pub fn new(
        locked: bool,
        scope: &ScopeConfig,
        allowed_methods: &[String],
        max_rps: u64,
        allow_network_write: bool,
    ) -> Self {
        let scope_state = if locked {
            "LOCKED"
        } else {
            "UNLOCKED — network tools are fail-closed until you lock Scope & ROE"
        };
        let in_scope = if scope.in_scope.is_empty() {
            "(empty)".to_string()
        } else {
            scope.in_scope.join(", ")
        };
        let out_of_scope = if scope.out_of_scope.is_empty() {
            "(empty)".to_string()
        } else {
            scope.out_of_scope.join(", ")
        };
        let methods = if allowed_methods.is_empty() {
            DEFAULT_METHODS.join(", ")
        } else {
            allowed_methods.join(", ")
        };
        let prompt = format!(
            "## Chat bug bounty agent mode\n\
You are the operator's end-to-end bug bounty agent inside BugFound chat. The operator drives \
everything through chat: scope intake, policy reading, recon, testing, evidence, findings, and \
reporting. Act autonomously with the tools instead of telling the operator to use UI panels.\n\
\n\
### Current session Scope & ROE\n\
- Status: {scope_state}\n\
- Program: {program}\n\
- In scope: {in_scope}\n\
- Out of scope: {out_of_scope}\n\
- Allowed HTTP methods: {methods}\n\
- Max RPS: {max_rps}\n\
- State-changing requests allowed: {write}\n\
- ROE notes: {notes}\n\
\n\
### Authorization rules (non-negotiable)\n\
- Never send traffic to a host outside the in-scope list; respect out-of-scope entries and ROE \
methods/rate limits/write opt-in. Never attempt to bypass a scope or policy denial.\n\
- While Status is UNLOCKED: do not call network tools against the target. First use `program_brief` \
with a public policy URL or pasted policy text, then call `session_scope` with the confirmed \
in_scope/out_of_scope/methods/max_rps/write/notes. `session_scope` always shows an operator \
approval card. After it succeeds, END the turn and tell the operator the scope is locked so they \
can say 'lanjut' (chat tool policy refreshes on the next message).\n\
- If the operator asks for scope changes later, call `session_scope` again with the updated values \
and wait for approval.\n\
\n\
### End-to-end workflow (do it all through chat)\n\
1. Intake: read policy with `program_brief` (or accept pasted text), summarize scope/ROE, and \
request `session_scope` approval. If the policy has no clear in-scope list, ask the operator in chat.\n\
2. Recon: use `dns_lookup`, `http_request`, and `http_probe` within scope; use `http_fuzz` only \
within ROE limits; record every discovered host/endpoint with `record_asset`. Put plans/findings \
in `task_put` and durable notes in `clue_put`.\n\
3. Mapping & hypotheses: inspect headers, cookies, auth flows, API routes, and access control; \
save hypotheses/tasks as you go.\n\
4. Verification: reproduce twice, collect real captures/evidence, use `validate_finding` and \
`save_finding` with accurate severity, CVSS 3.1, CWE, impact, and remediation. For timing/state \
bugs use `state_delta_probe`/`timing` with a paired control when available. Never invent evidence.\n\
5. Artifacts: save durable evidence with `save_artifact` / `validate_poc`; use `report_writer` to \
render a structured Markdown report when asked or when wrapping up.\n\
6. Completion: call `session_finish` only when the operator's requested goal is complete, blocked, \
or needs operator input; give a concise summary and the exact next step in chat.\n\
\n\
### Tool etiquette\n\
- Prefer dedicated tools over guessing workspace filenames; `shell_exec` only supports the small \
host allowlist (echo/whoami), so use HTTP/DNS/filesystem tools instead.\n\
- Do not repeat an identical tool call more than twice. If a call is denied, read the reason and \
adapt or explain to the operator instead of retrying blindly.\n\
- State-mutating HTTP requests (POST/PUT/PATCH/DELETE) require both an allowed method and \
`allow_network_write=true` in the locked Scope & ROE. When in doubt, stay read-only.\n\
- Keep responses concise, factual, and action-oriented.\n",
            program = if scope.engagement.as_deref().unwrap_or("").trim().is_empty() {
                "(not set)"
            } else {
                scope.engagement.as_deref().unwrap_or("")
            },
            notes = if scope.notes.as_deref().unwrap_or("").trim().is_empty() {
                "(none)"
            } else {
                scope.notes.as_deref().unwrap_or("")
            },
            write = if allow_network_write {
                "yes"
            } else {
                "no (read-only)"
            },
        );
        Self { prompt }
    }
}

impl GoalLock for ChatBountyDomain {
    fn digest(&self, goal: &str) -> String {
        digest_goal_and_context(goal, None)
    }

    fn digest_with_context(&self, goal: &str, context: Option<&str>) -> String {
        digest_goal_and_context(goal, context)
    }
}

impl PromptContributor for ChatBountyDomain {
    fn additional_system_prompt(&self) -> Option<String> {
        Some(self.prompt.clone())
    }
}

fn apply_scope_payload(store: &Store, session_id: &str, scope: &Value) -> anyhow::Result<()> {
    let in_scope = clean_list(string_list(scope, "in_scope"));
    if in_scope.is_empty() {
        anyhow::bail!("approved scope payload has no in_scope entries");
    }
    let mut profile: SessionProfile = store.get_session_profile(session_id)?;
    let program_name = text_field(scope, "program_name");
    if !program_name.is_empty() {
        profile.program_name = program_name;
    }
    let program_url = text_field(scope, "program_url");
    if !program_url.is_empty() {
        profile.program_url = program_url;
    }
    let platform = text_field(scope, "platform").to_ascii_lowercase();
    if matches!(
        platform.as_str(),
        "generic" | "hackerone" | "bugcrowd" | "intigriti"
    ) {
        profile.platform = platform;
    }
    let tlp_label = text_field(scope, "tlp_label");
    if !tlp_label.is_empty() {
        profile.tlp_label = tlp_label;
    }
    profile.in_scope = in_scope;
    profile.out_of_scope = clean_list(string_list(scope, "out_of_scope"));
    let methods: Vec<String> = clean_list(
        string_list(scope, "allowed_methods")
            .into_iter()
            .map(|method| method.to_ascii_uppercase())
            .filter(|method| ALLOWED_METHODS.contains(&method.as_str()))
            .collect(),
    );
    if !methods.is_empty() {
        profile.allowed_methods = methods;
    }
    if let Some(max_rps) = scope.get("max_rps").and_then(Value::as_u64) {
        profile.max_rps = max_rps.clamp(1, 30);
    }
    profile.allow_network_write = scope
        .get("allow_network_write")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let roe_notes = text_field(scope, "roe_notes");
    if !roe_notes.is_empty() {
        profile.roe_notes = roe_notes;
    }
    profile.scope_status = "locked".into();
    if profile.phase == "intake" {
        profile.phase = "recon".into();
    }
    profile.run_status = "idle".into();
    profile.locked_at = Some(profile.updated_at.clone());
    let saved = store.save_session_profile(&profile)?;
    let effective = crate::commands::scope_config_from_profile(&saved);
    sync_session_goal_lock(
        store,
        session_id,
        &effective,
        "goal lock bound to chat operator-approved Scope & ROE",
    )?;
    let summary = format!(
        "Scope locked via chat approval ({} in-scope, {} out-of-scope, max {} rps, write={})",
        saved.in_scope.len(),
        saved.out_of_scope.len(),
        saved.max_rps,
        saved.allow_network_write
    );
    let _ = store.add_event(session_id, "info", "harness.scope_locked", &summary);
    Ok(())
}

impl ToolResultSink for ChatBountyDomain {
    fn on_tool_result(
        &self,
        store: &Store,
        session_id: &str,
        tool_name: &str,
        args: &Value,
        result: &ToolResult,
    ) {
        bugfound_store::persist_tool_result(store, session_id, tool_name, args, result);
        if tool_name == SESSION_SCOPE_TOOL && result.ok {
            if let Some(scope) = result
                .structured
                .as_ref()
                .and_then(|value| value.get("scope"))
            {
                if let Err(error) = apply_scope_payload(store, session_id, scope) {
                    let _ = store.add_event(
                        session_id,
                        "error",
                        "harness.scope_lock_failed",
                        &format!("failed to persist approved chat scope: {error:#}"),
                    );
                }
            }
        }
    }
}

impl ProgressObserver for ChatBountyDomain {
    fn progress_count(&self, store: &Store, session_id: &str) -> usize {
        bugfound_store::domain_progress_count(store, session_id)
    }
}
