//! Desktop configuration, shared by every surface. Moved out of the removed
//! egui desktop crate so the Tauri shell, its tests and the evaluation tooling
//! all read one definition.
//!
//! This is byte-compatible with `config/bugfound.example.toml` and keeps the
//! historical `[policy]` budget aliases.

use anyhow::{anyhow, Context, Result};
use bugfound_policy::Mode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub llm: LlmCfg,
    pub agent: AgentCfg,
    pub policy: PolicyCfg,
    pub storage: StorageCfg,
    pub scope: bugfound_policy::ScopeConfig,
    pub network: NetworkCfg,
    pub external_tools: ExternalCfg,
    pub oob: OobCfg,
    /// Operator-only universal ROE mode. Read from here, never from a UI
    /// toggle, an LLM/tool value or `EngagementRoeOptions::default()`.
    pub authorization: AuthorizationCfg,
    /// Workspace handed to the runtime owner. Kept at the top level as well as
    /// in `[agent]` so older configs that only set one of them still work.
    #[serde(default = "default_workspace")]
    pub workspace: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            llm: LlmCfg::default(),
            agent: AgentCfg::default(),
            policy: PolicyCfg::default(),
            storage: StorageCfg::default(),
            scope: bugfound_policy::ScopeConfig::default(),
            network: NetworkCfg::default(),
            external_tools: ExternalCfg::default(),
            oob: OobCfg::default(),
            authorization: AuthorizationCfg::default(),
            workspace: default_workspace(),
        }
    }
}

/// Config-only universal ROE mode. Kept as a string so `validate` can reject
/// unknown values; `roe_options` produces the typed engagement option.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthorizationCfg {
    pub roe_policy_mode: String,
}

impl Default for AuthorizationCfg {
    fn default() -> Self {
        Self {
            roe_policy_mode: "strict".to_string(),
        }
    }
}

/// Optional external Collaborator admin endpoint and its bearer credential.
/// The secret is referenced by environment-variable name so it never lands in
/// the settings file; an empty resolved token fails the OOB path closed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OobCfg {
    pub endpoint: Option<String>,
    pub admin_token_env: Option<String>,
    pub token: Option<String>,
}

impl OobCfg {
    /// Resolve the pinned token or the named env var into the admin bearer
    /// secret. Missing/empty values stay empty (fail closed).
    pub fn admin_token(&self) -> String {
        if let Some(pinned) = self.token.as_deref() {
            let pinned = pinned.trim();
            if !pinned.is_empty() {
                return pinned.to_string();
            }
        }
        self.admin_token_env
            .as_deref()
            .and_then(|name| std::env::var(name.trim()).ok())
            .map(|value| value.trim().to_string())
            .unwrap_or_default()
    }
}

/// One managed LLM provider entry. The API key is stored exactly like the
/// top-level one (a literal key or an `env:VAR` reference) and is never
/// returned to the renderer.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProviderEntry {
    pub id: String,
    pub label: String,
    pub base_url: String,
    pub api_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmCfg {
    pub base_url: String,
    pub api_key: String,
    pub default_model: Option<String>,
    pub timeout_ms: u64,
    pub cost_per_1k_input: f64,
    pub cost_per_1k_output: f64,
    /// Hard cost ceiling in USD (0 = unlimited). Requires both token rates.
    #[serde(default)]
    pub max_cost_usd: f64,
    /// Extra models to try when the primary reports ModelNotFound.
    pub fallback_models: Vec<String>,
    /// Named providers managed from Settings. The active entry's endpoint and
    /// key are mirrored into `base_url`/`api_key`, so every existing code path
    /// keeps reading one canonical pair.
    #[serde(default)]
    pub providers: Vec<ProviderEntry>,
    /// Id of the provider whose endpoint/key is mirrored above.
    #[serde(default)]
    pub active_provider: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentCfg {
    pub mode: String,
    pub max_steps: usize,
    pub system_prompt: Option<String>,
    /// Legacy alias for `system_prompt`, preserved so settings saves cannot
    /// silently drop a key an older config file still carries.
    #[serde(default)]
    pub system: Option<String>,
    pub max_tool_calls: usize,
    pub max_network_calls: usize,
    pub requests_per_minute: u64,
    pub auto_approve_tools: Vec<String>,
    pub max_estimated_tokens: u64,
    /// Bounded search rounds (1..=10). Config-only.
    #[serde(default = "default_max_rounds")]
    pub max_rounds: usize,
    /// V3: opt into the LLM planner / adaptive engagement loop. Config-only.
    #[serde(default)]
    pub llm_planning: bool,
    /// Resume a version-checked checkpoint at engagement start. Config-only.
    #[serde(default)]
    pub resume_from_checkpoint: bool,
    /// Escape hatch: skip every approval prompt. Default off.
    pub auto_approve_all: bool,
    /// Legacy/UI workspace. Default "." for backwards compatibility.
    #[serde(default = "default_workspace")]
    pub workspace: String,
}

fn default_max_rounds() -> usize {
    1
}

fn default_workspace() -> String {
    ".".to_string()
}

/// One canonical mode parser for every surface: `full-auto` is an alias of
/// `full_auto`. Anything else is an error — never a silent FullAuto downgrade.
pub fn parse_mode(raw: &str) -> Result<Mode> {
    match raw.trim() {
        "ask" => Ok(Mode::Ask),
        "full_auto" | "full-auto" => Ok(Mode::FullAuto),
        other => Err(anyhow!(
            "invalid agent.mode '{other}' (expected 'ask' or 'full_auto')"
        )),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyCfg {
    pub allowed_tools: Vec<String>,
    pub denied_tools: Vec<String>,
    pub allowed_targets: Vec<String>,
    pub denied_targets: Vec<String>,
    pub max_steps_budget: usize,
    pub max_tool_calls_budget: usize,
    pub max_network_calls_budget: usize,
    pub requests_per_minute_budget: u64,
    pub max_tokens_budget: u64,
}

impl PolicyCfg {
    pub fn budgets(&self) -> bugfound_policy::BudgetConfig {
        bugfound_policy::BudgetConfig {
            max_tool_calls: self.max_tool_calls_budget,
            max_network_calls: self.max_network_calls_budget,
            requests_per_minute: self.requests_per_minute_budget,
            max_steps: self.max_steps_budget,
            max_tokens: self.max_tokens_budget,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageCfg {
    pub path: String,
    /// Retention window in days for audit/trace events, applied at startup.
    /// `0` disables retention entirely (fail closed: no automatic deletion).
    #[serde(default)]
    pub retention_days: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkCfg {
    pub allow_proxy: bool,
    pub proxy_url: Option<String>,
    pub trusted_local_targets: Vec<String>,
    /// Opt in to network-write tools during an engagement. Default off.
    pub allow_network_write: bool,
    /// Opt in to intrusive/fuzzing tools during an engagement. Default off.
    pub allow_intrusive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ExternalCfg {
    pub enabled: bool,
    pub auto_detect: bool,
    pub commands: BTreeMap<String, String>,
}

impl Default for LlmCfg {
    fn default() -> Self {
        Self {
            base_url: "https://api.openai.com".into(),
            api_key: String::new(),
            default_model: None,
            timeout_ms: 60_000,
            cost_per_1k_input: 0.0,
            cost_per_1k_output: 0.0,
            max_cost_usd: 0.0,
            fallback_models: Vec::new(),
            providers: Vec::new(),
            active_provider: None,
        }
    }
}

impl Default for AgentCfg {
    fn default() -> Self {
        Self {
            // Safe by default (T1): a fresh config asks before risky calls;
            // full autonomy is an explicit operator opt-in, never the default.
            mode: "ask".into(),
            // Safe autonomy defaults (2026-12-11): a fresh config is bounded
            // out of the box so a FullAuto/chat run cannot burn tokens or
            // hammer a target without limit. `0` still means unlimited when an
            // operator explicitly clears a field.
            max_steps: 40,
            system_prompt: None,
            system: None,
            max_tool_calls: 200,
            max_network_calls: 150,
            requests_per_minute: 60,
            // `auto_approve_all` already covers every tool; no redundant list.
            auto_approve_tools: Vec::new(),
            max_estimated_tokens: 300_000,
            max_rounds: default_max_rounds(),
            llm_planning: false,
            resume_from_checkpoint: false,
            // Safe by default (T1): false here; operators opt in explicitly.
            auto_approve_all: false,
            workspace: default_workspace(),
        }
    }
}

impl Default for StorageCfg {
    fn default() -> Self {
        Self {
            path: ".bugfound/bugfound.db".into(),
            retention_days: 0,
        }
    }
}

impl Default for ExternalCfg {
    fn default() -> Self {
        let mut commands = BTreeMap::new();
        commands.insert(
            "chrome_mcp".into(),
            "node eval/fixtures/chrome-mcp/chrome-mcp-wrapper.js {action} {url} {selector}".into(),
        );
        commands.insert(
            "playwright".into(),
            "node eval/fixtures/browser/playwright-wrapper.js {action} {url} {selector}".into(),
        );
        Self {
            enabled: true,
            auto_detect: true,
            commands,
        }
    }
}

/// Recursive table merge: known keys are updated, unknown keys (at any depth)
/// survive a settings save.
fn merge_toml_tables(
    dst: &mut toml::map::Map<String, toml::Value>,
    src: &toml::map::Map<String, toml::Value>,
) {
    for (key, value) in src {
        if let (Some(toml::Value::Table(existing)), toml::Value::Table(incoming)) =
            (dst.get_mut(key), value)
        {
            merge_toml_tables(existing, incoming);
        } else {
            dst.insert(key.clone(), value.clone());
        }
    }
}

/// Platform-aware config directory (dirs-style, without a new dependency).
/// Falls back to the current directory when no per-user location is available.
pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .map(|value| PathBuf::from(value).join("BugFound"))
            .unwrap_or_default()
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|value| {
                PathBuf::from(value)
                    .join("Library")
                    .join("Application Support")
                    .join("BugFound")
            })
            .unwrap_or_default()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .map(|base| base.join("bugfound"))
            .unwrap_or_default()
    }
}

/// Platform-aware per-user data directory for runtime files such as the DB.
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(|value| PathBuf::from(value).join("BugFound"))
            .unwrap_or_default()
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|value| {
                PathBuf::from(value)
                    .join("Library")
                    .join("Application Support")
                    .join("BugFound")
            })
            .unwrap_or_default()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|home| PathBuf::from(home).join(".local").join("share"))
            })
            .map(|base| base.join("bugfound"))
            .unwrap_or_default()
    }
}

/// Prefer an existing/cwd-relative path (backwards compatibility); otherwise
/// place the DB in the per-user data directory.
pub fn resolve_db_path(raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() || path.exists() || path.parent().is_some_and(|p| p.exists()) {
        return path;
    }
    let base = data_dir();
    if base.as_os_str().is_empty() {
        return path;
    }
    base.join(path.file_name().unwrap_or_default())
}

impl AppConfig {
    /// A missing file yields defaults; a malformed file is an error, never a
    /// silent fallback that hides a broken config.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parse config {}", path.display()))
    }

    /// Merge the serialized config into the existing document so keys this
    /// version does not know about are never dropped by a settings save.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create config dir {}", parent.display()))?;
            }
        }
        let ours = toml::Value::try_from(self).context("serialize config")?;
        let mut merged = if path.exists() {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("read config {}", path.display()))?;
            // S11: a corrupt existing file must fail loudly, never be silently
            // replaced by defaults (that would drop unknown keys and settings).
            toml::from_str::<toml::Value>(&text)
                .with_context(|| format!("parse existing config {}", path.display()))?
        } else {
            toml::Value::Table(Default::default())
        };
        if let (toml::Value::Table(dst), toml::Value::Table(src)) = (&mut merged, &ours) {
            merge_toml_tables(dst, src);
        }
        let text = toml::to_string_pretty(&merged).context("serialize config")?;
        // S11: write to a sibling temp file, then rename — a crash mid-write
        // cannot truncate the only copy of the operator's config.
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text).with_context(|| format!("write config {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("replace config {}", path.display()))
    }

    /// A non-zero `[policy]` budget wins over the legacy `[agent]` scalar.
    pub fn effective_budgets(&self) -> bugfound_policy::BudgetConfig {
        let b = self.policy.budgets();
        bugfound_policy::BudgetConfig {
            // Desktop operator default: no step cap. `usize::MAX` is used as
            // the unlimited sentinel because 0 means "unset" on both layers.
            max_steps: nonzero(b.max_steps, nonzero(self.agent.max_steps, usize::MAX)),
            max_tool_calls: nonzero(b.max_tool_calls, self.agent.max_tool_calls),
            max_network_calls: nonzero(b.max_network_calls, self.agent.max_network_calls),
            requests_per_minute: nonzero(b.requests_per_minute, self.agent.requests_per_minute),
            max_tokens: nonzero(b.max_tokens, self.agent.max_estimated_tokens),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_shape()?;
        resolve_api_key(&self.llm.api_key)?;
        Ok(())
    }

    /// Validate every field except API-key resolution. Settings may persist an
    /// `env:VAR` reference before that variable exists in the current process;
    /// resolution belongs to the moment the LLM is actually used.
    pub fn validate_shape(&self) -> Result<()> {
        let url = self.llm.base_url.trim();
        let (scheme, authority) = url
            .split_once("://")
            .ok_or_else(|| anyhow!("llm.base_url must start with http:// or https://"))?;
        if !matches!(scheme, "http" | "https") {
            return Err(anyhow!("llm.base_url must use the http or https scheme"));
        }
        let host = authority
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default()
            .trim();
        if host.is_empty() {
            return Err(anyhow!("llm.base_url must include a host"));
        }
        parse_mode(&self.agent.mode)?;
        // 0 is "unset" and lets `[policy] budgets.max_steps` win.
        if self.agent.max_steps > 200 {
            return Err(anyhow!(
                "agent.max_steps must be at most 200 (got {})",
                self.agent.max_steps
            ));
        }
        if !(1..=10).contains(&self.agent.max_rounds) {
            return Err(anyhow!(
                "agent.max_rounds must be in 1..=10 (got {})",
                self.agent.max_rounds
            ));
        }
        // 0 = disabled; an absurd window is almost certainly a typo (e.g. a
        // days/hours mix-up) and must never silently erase years of audit log.
        if self.storage.retention_days > 36_500 {
            return Err(anyhow!(
                "storage.retention_days must be at most 36500 (got {}); 0 disables retention",
                self.storage.retention_days
            ));
        }
        match self.authorization.roe_policy_mode.as_str() {
            "strict" | "permissive_audited" => {}
            other => {
                return Err(anyhow!(
                    "invalid authorization.roe_policy_mode '{other}' (expected 'strict' or 'permissive_audited')"
                ))
            }
        }
        if self.workspace.trim().is_empty() || self.agent.workspace.trim().is_empty() {
            return Err(anyhow!("workspace must not be empty"));
        }
        // Managed providers: ids are the handle the UI activates/deletes, so
        // they must be unique and non-empty, and every endpoint must be usable.
        let mut seen_ids = std::collections::BTreeSet::new();
        for provider in &self.llm.providers {
            if provider.id.trim().is_empty() {
                return Err(anyhow!("llm.providers entries must have a non-empty id"));
            }
            if !seen_ids.insert(provider.id.trim().to_string()) {
                return Err(anyhow!(
                    "duplicate llm.providers id '{}'",
                    provider.id.trim()
                ));
            }
            let url = provider.base_url.trim();
            let (scheme, authority) = url.split_once("://").ok_or_else(|| {
                anyhow!(
                    "llm.providers '{}' base_url must start with http:// or https://",
                    provider.id.trim()
                )
            })?;
            if !matches!(scheme, "http" | "https") {
                return Err(anyhow!(
                    "llm.providers '{}' base_url must use the http or https scheme",
                    provider.id.trim()
                ));
            }
            if authority
                .split(['/', '?', '#'])
                .next()
                .unwrap_or_default()
                .trim()
                .is_empty()
            {
                return Err(anyhow!(
                    "llm.providers '{}' base_url must include a host",
                    provider.id.trim()
                ));
            }
        }
        if let Some(active) = &self.llm.active_provider {
            if !self
                .llm
                .providers
                .iter()
                .any(|p| p.id.trim() == active.trim())
            {
                return Err(anyhow!(
                    "llm.active_provider '{}' does not match any managed provider",
                    active.trim()
                ));
            }
        }
        // A cost ceiling is unenforceable without both token rates.
        if self.llm.max_cost_usd < 0.0 {
            return Err(anyhow!("llm.max_cost_usd must not be negative"));
        }
        if self.llm.max_cost_usd > 0.0
            && (self.llm.cost_per_1k_input <= 0.0 || self.llm.cost_per_1k_output <= 0.0)
        {
            return Err(anyhow!(
                "llm.max_cost_usd > 0 requires llm.cost_per_1k_input and \
                 llm.cost_per_1k_output to be greater than 0 (got {} and {}); \
                 set both rates or disable the ceiling",
                self.llm.cost_per_1k_input,
                self.llm.cost_per_1k_output
            ));
        }
        Ok(())
    }

    /// The workspace to hand to the runtime owner: prefer the top-level
    /// canonical value, falling back to the legacy `[agent]` key.
    pub fn workspace(&self) -> &str {
        let top = self.workspace.trim();
        let legacy = self.agent.workspace.trim();
        // A legacy `[agent] workspace` wins over the untouched "." default.
        if top.is_empty() || (top == "." && legacy != ".") {
            legacy
        } else {
            top
        }
    }
}

/// Build the typed ROE option from the operator's config, never from
/// `EngagementRoeOptions::default()`.
pub fn roe_options(config: &AppConfig) -> bugfound_engagement::EngagementRoeOptions {
    let mode = match config.authorization.roe_policy_mode.as_str() {
        "permissive_audited" => bugfound_engagement::RoePolicyMode::PermissiveAudited,
        _ => bugfound_engagement::RoePolicyMode::Strict,
    };
    bugfound_engagement::EngagementRoeOptions { mode }
}

/// Build the bounded engagement loop option from config values.
pub fn loop_options(config: &AppConfig) -> bugfound_engagement::EngagementLoopOptions {
    bugfound_engagement::EngagementLoopOptions {
        max_rounds: config.agent.max_rounds,
        adaptive_planning: config.agent.llm_planning,
        llm_planning: config.agent.llm_planning,
    }
}

fn nonzero<T: Default + PartialEq + Copy>(value: T, fallback: T) -> T {
    if value == T::default() {
        fallback
    } else {
        value
    }
}

/// Resolve a literal API key or an `env:VAR` reference into the actual secret.
/// Never call this on a value that is about to cross IPC to the webview.
pub fn resolve_api_key(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if let Some(var) = raw.strip_prefix("env:") {
        let var = var.trim();
        if var.is_empty() {
            return Err(anyhow!("llm.api_key uses env: but variable name is empty"));
        }
        let value = std::env::var(var)
            .with_context(|| format!("environment variable '{var}' is not set"))?;
        if value.trim().is_empty() {
            return Err(anyhow!("environment variable '{var}' is empty"));
        }
        return Ok(value);
    }
    if raw.is_empty() {
        return Err(anyhow!(
            "llm.api_key is not set (use a literal key or api_key = \"env:VAR\")"
        ));
    }
    Ok(raw.to_string())
}

/// P1: a loopback scope entry without an explicit trust entry is the usual
/// cause of `host_not_allowed` in a local lab. Pure so it can be unit-tested.
pub fn loopback_trusted_targets_warning(config: &AppConfig) -> Option<String> {
    let has_loopback = config.scope.in_scope.iter().any(|pattern| {
        let pattern = pattern.trim().to_ascii_lowercase();
        pattern.contains("127.0.0.1") || pattern.contains("localhost") || pattern.contains("::1")
    });
    if has_loopback && config.network.trusted_local_targets.is_empty() {
        Some(
            "scope.in_scope contains a loopback target (127.0.0.1 / localhost / ::1) \
             but network.trusted_local_targets is empty; set network.trusted_local_targets \
             to the explicit loopback host(s) you trust (offline lab only) or network tools \
             will deny the target"
                .to_string(),
        )
    } else {
        None
    }
}

// Kept byte-for-byte identical to the settings round-trip parity test.
#[cfg(test)]
pub(crate) const POLICY_CONFIG: &str = r#"
[llm]
api_key = "test-key"

[agent]
mode = "full_auto"
max_steps = 7

[policy]
allowed_tools = ["http_request", "dns_lookup"]
denied_tools = ["shell"]
allowed_targets = ["example.com"]
denied_targets = ["evil.example.com"]
max_steps_budget = 11
max_tool_calls_budget = 22
max_network_calls_budget = 33
requests_per_minute_budget = 44
max_tokens_budget = 55
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_example_config() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.agent.mode, "ask");
        assert_eq!(cfg.agent.max_steps, 40);
        assert_eq!(cfg.effective_budgets().max_steps, 40);
        assert_eq!(cfg.effective_budgets().max_tool_calls, 200);
        assert_eq!(cfg.effective_budgets().max_network_calls, 150);
        assert_eq!(cfg.effective_budgets().requests_per_minute, 60);
        assert_eq!(cfg.effective_budgets().max_tokens, 300_000);
        assert_eq!(cfg.llm.base_url, "https://api.openai.com");
        assert_eq!(cfg.llm.timeout_ms, 60_000);
        assert_eq!(cfg.storage.path, ".bugfound/bugfound.db");
        assert_eq!(cfg.storage.retention_days, 0);
        assert!(!cfg.network.allow_proxy);
        assert!(!cfg.network.allow_network_write);
        assert!(!cfg.network.allow_intrusive);
        assert!(!cfg.agent.auto_approve_all);
        assert_eq!(cfg.agent.max_tool_calls, 200);
        assert_eq!(cfg.agent.max_network_calls, 150);
        assert_eq!(cfg.agent.requests_per_minute, 60);
        assert_eq!(cfg.agent.max_estimated_tokens, 300_000);
        assert!(cfg.external_tools.enabled);
        assert!(cfg.external_tools.auto_detect);
        assert!(cfg.external_tools.commands.contains_key("chrome_mcp"));
        assert!(cfg.external_tools.commands.contains_key("playwright"));
        assert!(cfg.oob.endpoint.is_none());
        assert!(cfg.oob.admin_token().is_empty());
        assert_eq!(cfg.authorization.roe_policy_mode, "strict");
        assert_eq!(cfg.agent.max_rounds, 1);
        assert!(!cfg.agent.llm_planning);
        assert_eq!(cfg.workspace, ".");
        assert_eq!(cfg.agent.workspace, ".");
    }

    #[test]
    fn engagement_opt_ins_share_the_cli_config_layout() {
        const TEXT: &str = r#"
[llm]
api_key = "test-key"

[agent]
mode = "full_auto"
auto_approve_all = true

[network]
allow_network_write = true
allow_intrusive = true
"#;
        let cfg: AppConfig = toml::from_str(TEXT).expect("parse config");
        cfg.validate().expect("validate config");
        assert!(cfg.network.allow_network_write);
        assert!(cfg.network.allow_intrusive);
        assert!(cfg.agent.auto_approve_all);
        let saved = toml::to_string_pretty(&cfg).expect("serialize config");
        let reloaded: AppConfig = toml::from_str(&saved).expect("reparse config");
        assert!(reloaded.network.allow_network_write);
        assert!(reloaded.network.allow_intrusive);
        assert!(reloaded.agent.auto_approve_all);
    }

    #[test]
    fn policy_section_round_trips_all_budget_keys() {
        let cfg: AppConfig = toml::from_str(POLICY_CONFIG).expect("parse config");
        cfg.validate().expect("validate config");
        assert_eq!(cfg.policy.allowed_tools, ["http_request", "dns_lookup"]);
        assert_eq!(cfg.policy.denied_tools, ["shell"]);
        assert_eq!(cfg.policy.allowed_targets, ["example.com"]);
        assert_eq!(cfg.policy.denied_targets, ["evil.example.com"]);
        let budgets = cfg.policy.budgets();
        assert_eq!(budgets.max_steps, 11);
        assert_eq!(budgets.max_tool_calls, 22);
        assert_eq!(budgets.max_network_calls, 33);
        assert_eq!(budgets.requests_per_minute, 44);
        assert_eq!(budgets.max_tokens, 55);

        let saved = toml::to_string_pretty(&cfg).expect("serialize config");
        let reloaded: AppConfig = toml::from_str(&saved).expect("reparse config");
        assert_eq!(reloaded.policy.allowed_tools, cfg.policy.allowed_tools);
        assert_eq!(reloaded.policy.denied_targets, cfg.policy.denied_targets);
        assert_eq!(reloaded.policy.max_tokens_budget, 55);
    }

    #[test]
    fn effective_budgets_prefer_policy_over_agent_scalars() {
        let cfg: AppConfig = toml::from_str(POLICY_CONFIG).expect("parse config");
        let effective = cfg.effective_budgets();
        assert_eq!(effective.max_steps, 11);
        assert_eq!(effective.max_tool_calls, 22);
        assert_eq!(effective.max_network_calls, 33);
        assert_eq!(effective.requests_per_minute, 44);
        assert_eq!(effective.max_tokens, 55);

        let fallback = AppConfig::default();
        let effective = fallback.effective_budgets();
        // A fresh config now carries safe bounded defaults instead of 0/unlimited.
        assert_eq!(effective.max_steps, 40);
        assert_eq!(effective.max_tool_calls, 200);
        assert_eq!(effective.max_network_calls, 150);
        assert_eq!(effective.requests_per_minute, 60);
        assert_eq!(effective.max_tokens, 300_000);

        // An operator who explicitly clears every budget still gets the
        // unlimited sentinel for max_steps and unset (0) for the rest.
        let unlimited = AppConfig {
            agent: AgentCfg {
                max_steps: 0,
                max_tool_calls: 0,
                max_network_calls: 0,
                requests_per_minute: 0,
                max_estimated_tokens: 0,
                ..AgentCfg::default()
            },
            ..AppConfig::default()
        };
        let effective = unlimited.effective_budgets();
        assert_eq!(effective.max_steps, usize::MAX);
        assert_eq!(effective.max_tool_calls, 0);
        assert_eq!(effective.max_network_calls, 0);
        assert_eq!(effective.requests_per_minute, 0);
        assert_eq!(effective.max_tokens, 0);
    }

    #[test]
    fn missing_file_loads_default() {
        let path = std::env::temp_dir().join(format!(
            "bugfound-desktop-missing-{}.toml",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let cfg = AppConfig::load(&path).unwrap();
        assert_eq!(cfg.agent.mode, "ask");
        assert!(cfg.external_tools.commands.contains_key("chrome_mcp"));
        assert!(cfg.external_tools.commands.contains_key("playwright"));
    }

    #[test]
    fn save_then_load_round_trip() {
        let path = std::env::temp_dir().join(format!(
            "bugfound-desktop-config-{}.toml",
            std::process::id()
        ));
        let mut cfg = AppConfig::default();
        cfg.llm.api_key = "literal-key".into();
        cfg.agent.mode = "full_auto".into();
        cfg.authorization.roe_policy_mode = "permissive_audited".into();
        cfg.oob.endpoint = Some("http://127.0.0.1:8082".into());
        cfg.oob.admin_token_env = Some("BUGFOUND_TEST_OOB".into());
        cfg.agent.llm_planning = true;
        cfg.agent.max_rounds = 4;
        cfg.storage.retention_days = 30;
        cfg.workspace = "/tmp/workspace".into();
        cfg.save(&path).unwrap();
        let loaded = AppConfig::load(&path).unwrap();
        assert_eq!(loaded.llm.api_key, "literal-key");
        assert_eq!(loaded.agent.mode, "full_auto");
        assert_eq!(loaded.authorization.roe_policy_mode, "permissive_audited");
        assert_eq!(
            loaded.oob.endpoint.as_deref(),
            Some("http://127.0.0.1:8082")
        );
        assert_eq!(
            loaded.oob.admin_token_env.as_deref(),
            Some("BUGFOUND_TEST_OOB")
        );
        assert!(loaded.agent.llm_planning);
        assert_eq!(loaded.agent.max_rounds, 4);
        assert_eq!(loaded.storage.retention_days, 30);
        assert_eq!(loaded.workspace, "/tmp/workspace");
        loaded.validate().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn settings_save_preserves_authorization_oob_and_llm_planning() {
        const TEXT: &str = r#"
[llm]
api_key = "test-key"
[agent]
mode = "full-auto"
llm_planning = true
max_rounds = 3
workspace = "legacy-workspace"
[authorization]
roe_policy_mode = "permissive_audited"
[oob]
endpoint = "http://127.0.0.1:8082"
admin_token_env = "BUGFOUND_OOB_TEST"
"#;
        let cfg: AppConfig = toml::from_str(TEXT).expect("parse config");
        assert!(matches!(
            parse_mode(&cfg.agent.mode).unwrap(),
            Mode::FullAuto
        ));
        assert!(matches!(
            roe_options(&cfg).mode,
            bugfound_engagement::RoePolicyMode::PermissiveAudited
        ));
        assert_eq!(loop_options(&cfg).max_rounds, 3);
        assert_eq!(cfg.workspace(), "legacy-workspace");
        let path = std::env::temp_dir().join(format!(
            "bugfound-shared-roundtrip-{}.toml",
            std::process::id()
        ));
        cfg.save(&path).expect("save config");
        let text = std::fs::read_to_string(&path).expect("read saved config");
        assert!(
            text.contains("[authorization]"),
            "section lost on save: {text}"
        );
        assert!(
            text.contains("roe_policy_mode"),
            "ROE key lost on save: {text}"
        );
        assert!(text.contains("[oob]"), "OOB section lost on save: {text}");
        assert!(
            text.contains("llm_planning"),
            "llm_planning lost on save: {text}"
        );
        let loaded = AppConfig::load(&path).expect("load config");
        assert_eq!(loaded.authorization.roe_policy_mode, "permissive_audited");
        assert_eq!(
            loaded.oob.endpoint.as_deref(),
            Some("http://127.0.0.1:8082")
        );
        assert!(loaded.agent.llm_planning);
        assert_eq!(loaded.agent.max_rounds, 3);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn parse_mode_accepts_full_auto_alias_in_both_surfaces() {
        assert_eq!(parse_mode("ask").unwrap(), Mode::Ask);
        assert_eq!(parse_mode("full_auto").unwrap(), Mode::FullAuto);
        assert_eq!(parse_mode(" full-auto ").unwrap(), Mode::FullAuto);
        assert!(parse_mode("yolo").is_err());
        assert!(parse_mode("").is_err());
    }

    #[test]
    fn validate_rejects_bad_values() {
        let mut cfg = AppConfig::default();
        cfg.llm.api_key = "key".into();
        cfg.validate().unwrap();

        cfg.llm.base_url = "ftp://example.com".into();
        assert!(cfg.validate().is_err());
        cfg.llm.base_url = "https://".into();
        assert!(cfg.validate().is_err());

        cfg.llm.base_url = "https://api.openai.com".into();
        cfg.agent.mode = "yolo".into();
        assert!(cfg.validate().is_err());
        cfg.agent.mode = "full-auto".into(); // documented alias
        assert!(cfg.validate().is_ok());

        cfg.agent.mode = "ask".into();
        cfg.agent.max_steps = 0; // unset: valid, policy budget wins
        assert!(cfg.validate().is_ok());
        cfg.agent.max_steps = 201;
        assert!(cfg.validate().is_err());
        cfg.agent.max_steps = 0;

        cfg.authorization.roe_policy_mode = "permissive".into();
        assert!(cfg.validate().is_err());
        cfg.authorization.roe_policy_mode = "strict".into();
        cfg.agent.max_rounds = 0;
        assert!(cfg.validate().is_err());
        cfg.agent.max_rounds = 1;
        cfg.storage.retention_days = 36_501;
        assert!(cfg.validate().is_err());
        cfg.storage.retention_days = 36_500;
        assert!(cfg.validate().is_ok());
        cfg.storage.retention_days = 0;
        cfg.workspace = String::new();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn resolve_api_key_literal_and_env() {
        assert_eq!(resolve_api_key(" sk-secret ").unwrap(), "sk-secret");
        assert!(resolve_api_key("").is_err());
        assert!(resolve_api_key("env:").is_err());

        let var = format!("BUGFOUND_DESKTOP_TEST_KEY_{}", std::process::id());
        std::env::set_var(&var, "env-secret");
        assert_eq!(
            resolve_api_key(&format!("env:{var}")).unwrap(),
            "env-secret"
        );
        std::env::set_var(&var, "   ");
        assert!(resolve_api_key(&format!("env:{var}")).is_err());
        std::env::remove_var(&var);
        assert!(resolve_api_key(&format!("env:{var}")).is_err());
    }

    #[test]
    fn oob_admin_token_prefers_pinned_then_env() {
        let cfg = OobCfg::default();
        assert!(cfg.admin_token().is_empty());

        let var = format!("BUGFOUND_DESKTOP_TEST_OOB_{}", std::process::id());
        std::env::set_var(&var, "env-admin-secret");
        let cfg = OobCfg {
            endpoint: None,
            admin_token_env: Some(var.clone()),
            token: None,
        };
        assert_eq!(cfg.admin_token(), "env-admin-secret");
        let pinned = OobCfg {
            token: Some("pinned-secret".into()),
            ..cfg
        };
        assert_eq!(pinned.admin_token(), "pinned-secret");
        std::env::remove_var(&var);
    }

    #[test]
    fn cost_rates_required_when_ceiling_set() {
        let cfg: AppConfig = toml::from_str("[llm]\napi_key = \"test-key\"\nmax_cost_usd = 1.0\n")
            .expect("parse config");
        let error = cfg.validate().expect_err("ceiling without rates must fail");
        assert!(error.to_string().contains("max_cost_usd"), "{error}");
        assert!(error.to_string().contains("cost_per_1k_input"), "{error}");

        let cfg: AppConfig = toml::from_str(
            "[llm]\napi_key = \"test-key\"\nmax_cost_usd = 1.0\ncost_per_1k_input = 0.1\ncost_per_1k_output = 0.2\n",
        )
        .expect("parse config");
        cfg.validate()
            .expect("ceiling with both rates must validate");

        let cfg: AppConfig =
            toml::from_str("[llm]\napi_key = \"test-key\"\n").expect("parse config");
        cfg.validate().expect("no ceiling must validate");
    }

    #[test]
    fn loopback_scope_warns_without_trusted_targets() {
        let cfg: AppConfig =
            toml::from_str("[llm]\napi_key = \"test-key\"\n[scope]\nin_scope = [\"127.0.0.1\"]\n")
                .expect("parse config");
        let warning = loopback_trusted_targets_warning(&cfg)
            .expect("loopback scope must warn without a trusted target");
        assert!(warning.contains("trusted_local_targets"), "{warning}");

        let cfg: AppConfig = toml::from_str(
            "[llm]\napi_key = \"test-key\"\n[scope]\nin_scope = [\"localhost:8080\"]\n[network]\ntrusted_local_targets = [\"localhost\"]\n",
        )
        .expect("parse config");
        assert!(loopback_trusted_targets_warning(&cfg).is_none());

        let cfg: AppConfig = toml::from_str(
            "[llm]\napi_key = \"test-key\"\n[scope]\nin_scope = [\"example.com\"]\n",
        )
        .expect("parse config");
        assert!(loopback_trusted_targets_warning(&cfg).is_none());
    }
}
