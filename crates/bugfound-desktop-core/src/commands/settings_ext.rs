//! Extended Settings save: workspace, retention, LLM endpoint, budgets, scope,
//! network, and external tools in one validated write.

use crate::dto::{AppError, AppResult, ExtendedSettingsInput};
use crate::AppState;

/// Mirror the canonical `llm` endpoint/key into the active managed-provider
/// entry so a direct Settings edit cannot leave the provider list stale.
pub(super) fn sync_active_provider(config: &mut crate::config::AppConfig) {
    let Some(active) = config.llm.active_provider.clone() else {
        return;
    };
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

/// Trim, drop empties, and de-duplicate case-insensitively (first spelling wins).
fn clean_list(items: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for raw in items {
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed);
        }
    }
    out
}

/// Save the full Settings surface. Every field is optional; absent keys leave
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
        match external
            .browser_adapter
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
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

    sync_active_provider(&mut config);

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
