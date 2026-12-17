//! Managed LLM providers: the list, upsert, delete, and activate commands.
//! API keys stay on disk and never cross IPC.

use crate::dto::{AppError, AppResult, ProviderSaveInput, ProviderView};
use crate::AppState;
use bugfound_store::redact;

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

fn provider_view(provider: &crate::config::ProviderEntry, active_id: Option<&str>) -> ProviderView {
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
        return Err(AppError::InvalidInput(
            "Provider base URL is required.".into(),
        ));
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
    let active_id = config.llm.active_provider.clone();
    *state
        .config
        .lock()
        .map_err(|e| AppError::Config(format!("config lock poisoned: {e}")))? = config;
    Ok(provider_view(&entry, active_id.as_deref()))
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
