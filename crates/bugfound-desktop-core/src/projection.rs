//! The only path from the store to the webview. Every string that can contain
//! user or tool data is redacted here, on the Rust side, before serialization.

use crate::config::AppConfig;
use crate::dto::{
    AppSnapshot, BudgetSnapshot, ExternalToolsSettingsSnapshot, NetworkSettingsSnapshot,
    ScopeSettingsSnapshot, SessionSummary, SettingsSnapshot,
};
use bugfound_store::{redact, Store};

/// Maximum sessions sent in the initial snapshot. The full history is loaded
/// on demand by `session.history` in a later phase.
const INITIAL_SESSION_LIMIT: usize = 50;

/// `usize::MAX`/`u64::MAX` are internal "unlimited" sentinels. The renderer
/// represents unlimited as 0, which also round-trips through Settings save
/// (a sentinel would reach JavaScript as an unsafe float and fail to parse).
fn ui_budget(value: usize) -> usize {
    if value == usize::MAX {
        0
    } else {
        value
    }
}

fn ui_budget_u64(value: u64) -> u64 {
    if value == u64::MAX {
        0
    } else {
        value
    }
}

pub fn app_snapshot(store: &Store, config: &AppConfig) -> anyhow::Result<AppSnapshot> {
    let sessions = store
        .list_sessions(INITIAL_SESSION_LIMIT)?
        .into_iter()
        .map(|session| SessionSummary {
            id: session.id,
            title: truncate(&redact(&session.goal), 80),
            state: session.state,
            model: session.model.map(|m| redact(&m)),
            created_at: session.created_at,
            updated_at: session.updated_at,
        })
        .collect();

    let budgets = config.effective_budgets();
    let browser_adapter = if !config.external_tools.enabled {
        "disabled".to_string()
    } else if config.external_tools.commands.contains_key("chrome_mcp") {
        "chrome_mcp".to_string()
    } else if config.external_tools.commands.contains_key("playwright") {
        "playwright".to_string()
    } else {
        "disabled".to_string()
    };
    let settings = SettingsSnapshot {
        mode: config.agent.mode.clone(),
        // The workspace is an operator-controlled local path; redact anyway so
        // an accidentally pasted secret cannot leak into the renderer.
        workspace: redact(&workspace_from_config(config)),
        base_url: redact(&config.llm.base_url),
        base_url_configured: !config.llm.base_url.trim().is_empty(),
        api_key_source: api_key_source(&config.llm.api_key),
        api_key_hint: api_key_hint(&config.llm.api_key),
        default_model: config.llm.default_model.as_ref().map(|m| redact(m)),
        storage_path: redact(&config.storage.path),
        budgets: BudgetSnapshot {
            max_steps: ui_budget(budgets.max_steps),
            max_tool_calls: ui_budget(budgets.max_tool_calls),
            max_network_calls: ui_budget(budgets.max_network_calls),
            requests_per_minute: ui_budget_u64(budgets.requests_per_minute),
            max_tokens: ui_budget_u64(budgets.max_tokens),
        },
        timeout_ms: config.llm.timeout_ms,
        retention_days: config.storage.retention_days,
        llm_planning: config.agent.llm_planning,
        scope: ScopeSettingsSnapshot {
            in_scope: config.scope.in_scope.clone(),
            out_of_scope: config.scope.out_of_scope.clone(),
            notes: config
                .scope
                .notes
                .as_deref()
                .map(redact)
                .unwrap_or_default(),
        },
        network: NetworkSettingsSnapshot {
            allow_proxy: config.network.allow_proxy,
            proxy_url: config
                .network
                .proxy_url
                .as_deref()
                .map(redact)
                .unwrap_or_default(),
            allow_network_write: config.network.allow_network_write,
            allow_intrusive: config.network.allow_intrusive,
        },
        external_tools: ExternalToolsSettingsSnapshot {
            enabled: config.external_tools.enabled,
            auto_detect: config.external_tools.auto_detect,
            browser_adapter,
        },
    };

    Ok(AppSnapshot {
        product: "BugFound".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        status: "ready".into(),
        startup_warnings: Vec::new(),
        sessions,
        settings,
    })
}

fn workspace_from_config(config: &AppConfig) -> String {
    let resolved = config.workspace();
    if resolved.trim().is_empty() {
        ".".into()
    } else {
        resolved.to_string()
    }
}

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

/// Expose only an `env:VAR` reference, never a literal key. Settings uses this
/// as the prefill value so the renderer never receives the secret itself.
fn api_key_hint(raw: &str) -> String {
    let raw = raw.trim();
    if raw.starts_with("env:") && raw.len() > 4 {
        redact(raw)
    } else {
        String::new()
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_source_never_returns_the_value() {
        assert_eq!(api_key_source("sk-live-1234"), "literal");
        assert_eq!(api_key_source("env:OPENAI_API_KEY"), "env");
        assert_eq!(api_key_source("  "), "missing");
    }

    #[test]
    fn api_key_hint_exposes_only_env_references() {
        assert_eq!(api_key_hint("env:OPENAI_API_KEY"), "env:OPENAI_API_KEY");
        assert_eq!(api_key_hint("sk-live-1234"), "");
        assert_eq!(api_key_hint(""), "");
    }

    #[test]
    fn unlimited_budgets_are_rendered_as_zero() {
        // usize::MAX/u64::MAX are internal sentinels; JavaScript would receive
        // them as an unsafe float (1.8446744073709552e19) and a Settings save
        // would then fail serde's integer check.
        assert_eq!(ui_budget(usize::MAX), 0);
        assert_eq!(ui_budget(12), 12);
        assert_eq!(ui_budget_u64(u64::MAX), 0);
        assert_eq!(ui_budget_u64(0), 0);
        assert_eq!(ui_budget_u64(500), 500);
    }

    #[test]
    fn default_snapshot_reports_safe_bounded_steps() {
        let dir = std::env::temp_dir().join(format!("bf-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(dir.join("bf.db")).expect("open temp store");
        let config = AppConfig::default();
        let snapshot = app_snapshot(&store, &config).expect("snapshot");
        assert_eq!(snapshot.settings.budgets.max_steps, 40);
        assert_eq!(snapshot.settings.budgets.max_tokens, 300_000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_unlimited_steps_are_rendered_as_zero() {
        let dir = std::env::temp_dir().join(format!("bf-budget-u-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(dir.join("bf.db")).expect("open temp store");
        let mut config = AppConfig::default();
        // Operator cleared both layers -> effective max_steps is the usize::MAX sentinel.
        config.agent.max_steps = 0;
        let snapshot = app_snapshot(&store, &config).expect("snapshot");
        assert_eq!(snapshot.settings.budgets.max_steps, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncate_keeps_the_ellipsis_within_the_limit() {
        let out = truncate("abcdefghij", 5);
        assert_eq!(out.chars().count(), 5);
        assert!(out.ends_with('…'));
    }

    #[test]
    fn snapshot_never_serializes_a_secret() {
        let dir = std::env::temp_dir().join(format!("bf-phase0-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(dir.join("bf.db")).expect("open temp store");

        let mut config = AppConfig::default();
        config.llm.api_key = "sk-live-DO-NOT-LEAK".into();

        let snapshot = app_snapshot(&store, &config).expect("snapshot");
        let json = serde_json::to_string(&snapshot).expect("serialize");

        assert_eq!(snapshot.settings.api_key_source, "literal");
        assert!(
            !json.contains("DO-NOT-LEAK"),
            "secret crossed the IPC boundary"
        );

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
