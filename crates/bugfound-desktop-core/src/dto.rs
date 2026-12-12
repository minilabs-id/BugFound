//! Serializable view models. Nothing in here may contain a secret or an
//! unreviewed tool payload: redaction happens in `projection.rs` before a DTO
//! is built.

use serde::Serialize;

/// Serializable error for Tauri commands. `kind` is typed for future frontend
/// branching; Phase 0 flattens it to `message` in the UI.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "message", rename_all = "camelCase")]
pub enum AppError {
    Config(String),
    Storage(String),
    InvalidInput(String),
    Internal(String),
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(m) => write!(f, "config error: {m}"),
            Self::Storage(m) => write!(f, "storage error: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<anyhow::Error> for AppError {
    fn from(error: anyhow::Error) -> Self {
        Self::Internal(error.to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSnapshot {
    pub product: String,
    pub version: String,
    pub status: String,
    /// Non-empty when config or DB startup degraded to a safe fallback.
    pub startup_warnings: Vec<String>,
    pub sessions: Vec<SessionSummary>,
    pub settings: SettingsSnapshot,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummary {
    pub id: String,
    pub title: String,
    pub state: String,
    pub model: Option<String>,
    pub created_at: String,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeSettingsSnapshot {
    #[serde(default)]
    pub in_scope: Vec<String>,
    #[serde(default)]
    pub out_of_scope: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSettingsSnapshot {
    pub allow_proxy: bool,
    #[serde(default)]
    pub proxy_url: String,
    pub allow_network_write: bool,
    pub allow_intrusive: bool,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalToolsSettingsSnapshot {
    pub enabled: bool,
    pub auto_detect: bool,
    pub browser_adapter: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsSnapshot {
    pub mode: String,
    pub workspace: String,
    /// Non-secret: the configured endpoint, so Settings can prefill the field.
    pub base_url: String,
    pub base_url_configured: bool,
    /// `env`, `literal`, or `missing`. Never the value itself.
    pub api_key_source: String,
    /// Only the `env:VAR` reference; empty for a literal key or no key.
    pub api_key_hint: String,
    pub default_model: Option<String>,
    pub storage_path: String,
    pub budgets: BudgetSnapshot,
    pub timeout_ms: u64,
    pub retention_days: usize,
    pub llm_planning: bool,
    pub scope: ScopeSettingsSnapshot,
    pub network: NetworkSettingsSnapshot,
    pub external_tools: ExternalToolsSettingsSnapshot,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSnapshot {
    pub max_steps: usize,
    pub max_tool_calls: usize,
    pub max_network_calls: usize,
    pub requests_per_minute: u64,
    pub max_tokens: u64,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtendedSettingsInput {
    pub workspace: Option<String>,
    pub retention_days: Option<usize>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub default_model: Option<String>,
    pub timeout_ms: Option<u64>,
    pub mode: Option<String>,
    pub llm_planning: Option<bool>,
    pub budgets: Option<BudgetSnapshot>,
    pub scope: Option<ScopeSettingsSnapshot>,
    pub network: Option<NetworkSettingsSnapshot>,
    pub external_tools: Option<ExternalToolsSettingsSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineItem {
    pub id: String,
    /// `user` | `assistant` | `activity` | `system`. `activity` rows are
    /// collapsed by default and expandable in the frontend.
    pub kind: String,
    pub role: String,
    pub text: String,
    /// ISO timestamp from the durable row, when available.
    #[serde(default)]
    pub ts: Option<String>,
    /// Short, redacted metadata shown only when an activity row is expanded.
    #[serde(default)]
    pub meta: Option<String>,
}

/// Live usage against configured limits. Limits are computed by the Rust
/// config so the renderer never needs to read a config file.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetStatus {
    pub steps_used: usize,
    pub steps_max: usize,
    pub tool_calls_used: usize,
    pub tool_calls_max: usize,
    pub network_calls_used: usize,
    pub network_calls_max: usize,
    pub calls_in_window: usize,
    pub rpm_max: u64,
    pub tokens_used: u64,
    pub tokens_max: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalSummary {
    pub id: String,
    pub session_id: String,
    pub tool: String,
    pub risk: String,
    pub reason: Option<String>,
    pub args_redacted: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingSummary {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub verdict: String,
    pub confidence: String,
    pub catalog_version: String,
    pub tlp_label: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvestigationView {
    pub engagement_id: String,
    pub revision: u64,
    pub phase: String,
    pub catalog_version: String,
    pub tlp_label: String,
    pub plan_steps: usize,
    pub open_hypotheses: usize,
    pub coverage_rows: usize,
    pub reflections: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventView {
    pub kind: String,
    pub actor: String,
    pub step_id: String,
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportView {
    pub path: String,
    pub text: String,
}

/// Managed provider as the UI sees it: the key itself never crosses IPC.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderView {
    pub id: String,
    pub label: String,
    pub base_url: String,
    pub active: bool,
    pub api_key_source: String,
    pub api_key_hint: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderSaveInput {
    /// Empty creates a new provider (the id is derived from the label).
    #[serde(default)]
    pub id: Option<String>,
    pub label: String,
    pub base_url: String,
    /// Empty keeps the stored key for an existing provider.
    #[serde(default)]
    pub api_key: Option<String>,
    /// Mirror this provider into the active LLM endpoint after saving.
    #[serde(default)]
    pub activate: bool,
}

pub type SessionProfileView = bugfound_store::SessionProfile;
pub type EvidenceCaptureView = bugfound_store::EvidenceCapture;
pub type EvidenceDiffView = bugfound_store::EvidenceDiff;

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionProfilePatch {
    pub program_name: Option<String>,
    pub program_url: Option<String>,
    pub platform: Option<String>,
    pub tlp_label: Option<String>,
    pub in_scope: Option<Vec<String>>,
    pub out_of_scope: Option<Vec<String>>,
    pub allowed_methods: Option<Vec<String>>,
    pub max_rps: Option<u64>,
    pub allow_network_write: Option<bool>,
    pub roe_notes: Option<String>,
    pub phase: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefImportInput {
    pub url: Option<String>,
    pub raw_text: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefImportResult {
    pub profile: SessionProfileView,
    pub summary: String,
    pub reporting_rules: Vec<String>,
    pub fetched_from_url: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayRequestInput {
    pub baseline_capture_id: Option<String>,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayResultView {
    pub capture: EvidenceCaptureView,
    pub diff: Option<EvidenceDiffView>,
}
