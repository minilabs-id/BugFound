import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Dialog } from "../../components/Dialog";
import { Icon, type IconName } from "../../components/Icon";
import {
  modelsList,
  providerActivate,
  providerDelete,
  providerSave,
  providersList,
  settingsSaveExtended,
} from "../../lib/ipc";
import { normalizeProviderBaseUrl, resolveBaseUrlForApiKey, sanitizeDiscoveryError, shouldAutoFetchModels } from "../../lib/providerDiscovery";
import { parseBudgetInput } from "../../lib/format";
import { errorMessage } from "../../lib/runtimeEvents";
import type { ExternalToolsSettings, ProviderView, SettingsSnapshot } from "../../lib/types";
import { useAppStore } from "../../state/appStore";
import type { ViewMode } from "../../state/uiStore";

export type SettingsTab =
  | "general"
  | "provider"
  | "model"
  | "policy"
  | "scope"
  | "tools"
  | "shortcuts";

interface Props {
  settings: SettingsSnapshot;
  viewMode: ViewMode;
  onViewModeChange: (mode: ViewMode) => void;
  initialTab?: SettingsTab;
  onSaved?: () => void;
  onClose: () => void;
}

type SaveState = "idle" | "saving" | "saved" | "error";

const NAV_ITEMS: { id: SettingsTab; icon: IconName; label: string; subtitle: string }[] = [
  { id: "general", icon: "sliders", label: "General", subtitle: "Tool activity, workspace path, and local storage." },
  { id: "provider", icon: "key", label: "Provider", subtitle: "Manage LLM providers: endpoint, credentials, and which one is active." },
  { id: "model", icon: "model", label: "Model", subtitle: "" },
  { id: "policy", icon: "shield", label: "Policy & Budgets", subtitle: "Approval guardrails, planning mode, and session limits." },
  { id: "scope", icon: "globe", label: "Network & Proxy", subtitle: "Local proxy routing, write guardrails, and network defaults." },
  { id: "tools", icon: "terminal", label: "Tools & Adapters", subtitle: "External scanners and browser automation adapters." },
  { id: "shortcuts", icon: "keyboard", label: "Shortcuts", subtitle: "Keyboard navigation across sessions and dialogs." },
];

const BROWSER_ADAPTERS: { value: ExternalToolsSettings["browserAdapter"]; label: string }[] = [
  { value: "chrome_mcp", label: "Chrome MCP" },
  { value: "playwright", label: "Playwright" },
  { value: "disabled", label: "Disabled" },
];

const SHORTCUTS: [string, string][] = [
  ["Ctrl + N", "New session"],
  ["Ctrl + B", "Toggle sidebar"],
  ["Ctrl + J", "Toggle Scope & Report drawer"],
  ["Ctrl + ,", "Open settings"],
  ["Ctrl + /", "Keyboard shortcuts"],
  ["Enter", "Send message or steer active turn"],
  ["Shift + Enter", "Insert newline"],
  ["Esc", "Stop active turn or close dialog"],
];

function numOrZero(raw: string): number {
  return parseBudgetInput(raw);
}

/** Trim provider/backend jargon before it reaches the Model picker. */
function friendlyModelsError(message: string): string {
  if (/api_key is not set/i.test(message)) {
    return "No API key configured. Add a provider key under Provider.";
  }
  return message;
}

export function SettingsDialog({
  settings,
  viewMode,
  onViewModeChange,
  initialTab = "general",
  onSaved,
  onClose,
}: Props) {
  const [tab, setTab] = useState<SettingsTab>(initialTab);

  // General
  const [workspace, setWorkspace] = useState(settings.workspace || "./engagement");
  const [retentionDays, setRetentionDays] = useState(String(settings.retentionDays ?? 30));

  // Provider & Model
  const [baseUrl, setBaseUrl] = useState(settings.baseUrl || "https://api.openai.com");
  const [apiKey, setApiKey] = useState(settings.apiKeyHint);
  const [model, setModel] = useState(settings.defaultModel ?? "");
  const [timeoutMs, setTimeoutMs] = useState(String(settings.timeoutMs ?? 60000));

  // Policy & Budgets
  const [mode, setMode] = useState(settings.mode || "ask");
  const [llmPlanning, setLlmPlanning] = useState(Boolean(settings.llmPlanning));
  const [maxSteps, setMaxSteps] = useState(String(settings.budgets.maxSteps));
  const [maxToolCalls, setMaxToolCalls] = useState(String(settings.budgets.maxToolCalls));
  const [maxNetworkCalls, setMaxNetworkCalls] = useState(String(settings.budgets.maxNetworkCalls));
  const [rpm, setRpm] = useState(String(settings.budgets.requestsPerMinute));
  const [maxTokens, setMaxTokens] = useState(String(settings.budgets.maxTokens));

  // Network & Proxy (Scope & ROE are configured per-session in Workspace Drawer)
  const [allowProxy, setAllowProxy] = useState(Boolean(settings.network?.allowProxy));
  const [proxyUrl, setProxyUrl] = useState(settings.network?.proxyUrl ?? "http://127.0.0.1:8080");
  const [allowNetworkWrite, setAllowNetworkWrite] = useState(Boolean(settings.network?.allowNetworkWrite));
  const [allowIntrusive, setAllowIntrusive] = useState(Boolean(settings.network?.allowIntrusive));

  // External Tools
  const [toolsEnabled, setToolsEnabled] = useState(settings.externalTools?.enabled ?? true);
  const [autoDetect, setAutoDetect] = useState(settings.externalTools?.autoDetect ?? true);
  const [browserAdapter, setBrowserAdapter] = useState<ExternalToolsSettings["browserAdapter"]>(
    settings.externalTools?.browserAdapter ?? "chrome_mcp",
  );

  const [saveState, setSaveState] = useState<SaveState>("idle");
  const [saveError, setSaveError] = useState("");
  const [dirty, setDirty] = useState(false);
  const [models, setModels] = useState<string[]>([]);
  const [modelsState, setModelsState] = useState<"idle" | "loading" | "error">("idle");
  const [modelsError, setModelsError] = useState("");
  const [modelFilter, setModelFilter] = useState("");
  const [providers, setProviders] = useState<ProviderView[]>([]);
  const [providersState, setProvidersState] = useState<"loading" | "idle" | "error">("idle");
  const [providersError, setProvidersError] = useState("");
  const [providerAction, setProviderAction] = useState("");
  const [pendingProviderDelete, setPendingProviderDelete] = useState<string | null>(null);
  const [providerLabel, setProviderLabel] = useState("");
  const [providerBaseUrl, setProviderBaseUrl] = useState("");
  const [providerApiKey, setProviderApiKey] = useState("");
  const [showProviderKey, setShowProviderKey] = useState(false);
  const [editingProviderId, setEditingProviderId] = useState<string | null>(null);
  const modelsRequestIdRef = useRef(0);
  const didMountModelsRef = useRef(false);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  // The pinned model is persisted as the default model; the list below only
  // offers the models that are not pinned yet and match the search box.
  const pinnedModel = model.trim();
  const searchResults = useMemo(() => {
    const query = modelFilter.trim().toLowerCase();
    const pinnedKey = model.trim().toLowerCase();
    return models.filter((id) => {
      const key = id.toLowerCase();
      if (pinnedKey && key === pinnedKey) return false;
      return query ? key.includes(query) : true;
    });
  }, [models, modelFilter, model]);

  const providerFormHasInput = Boolean(
    providerLabel.trim() || providerBaseUrl.trim() || providerApiKey.trim(),
  );
  const activeProvider = providers.find((provider) => provider.active) ?? null;

  const pinModel = (id: string) => {
    setModel(id);
    setModelFilter("");
    markDirty();
    setSaveState("idle");
    setSaveError("");
  };

  const unpinModel = () => {
    setModel("");
    setModelFilter("");
    markDirty();
    setSaveState("idle");
    setSaveError("");
  };

  const startEditProvider = (provider: ProviderView) => {
    setEditingProviderId(provider.id);
    setProviderLabel(provider.label);
    setProviderBaseUrl(provider.baseUrl);
    // The stored key never crosses IPC; blank means "keep the current key".
    setProviderApiKey("");
    setShowProviderKey(false);
    setProvidersError("");
    setProviderAction("");
  };

  const cancelProviderEdit = () => {
    setEditingProviderId(null);
    setProviderLabel("");
    setProviderBaseUrl("");
    setProviderApiKey("");
    setShowProviderKey(false);
    setProvidersError("");
  };

  const loadModels = useCallback(
    async (override?: { baseUrl?: string; apiKey?: string }) => {
      const requestId = ++modelsRequestIdRef.current;
      const targetBaseUrl = override?.baseUrl ?? baseUrl;
      const targetApiKey = override?.apiKey ?? apiKey;
      setModelsState("loading");
      setModelsError("");
      try {
        const fetched = await modelsList({
          baseUrl: targetBaseUrl,
          apiKey: targetApiKey,
        });
        if (requestId !== modelsRequestIdRef.current) return;
        setModels(fetched);
        setModelsState("idle");
      } catch (error) {
        if (requestId !== modelsRequestIdRef.current) return;
        setModels([]);
        setModelsState("error");
        setModelsError(friendlyModelsError(sanitizeDiscoveryError(errorMessage(error), targetApiKey)));
      }
    },
    [baseUrl, apiKey],
  );

  // Initial load on dialog open (uses saved settings), followed by debounced
  // live discovery whenever the operator edits Base URL or API key.
  useEffect(() => {
    if (!didMountModelsRef.current) {
      didMountModelsRef.current = true;
      void loadModels({ baseUrl: settings.baseUrl, apiKey: settings.apiKeyHint });
      return;
    }
    if (!shouldAutoFetchModels(baseUrl, apiKey)) {
      return;
    }
    const timer = window.setTimeout(() => {
      void loadModels({ baseUrl, apiKey });
    }, 400);
    return () => window.clearTimeout(timer);
  }, [baseUrl, apiKey, loadModels, settings.baseUrl, settings.apiKeyHint]);

  const loadProviders = useCallback(async () => {
    setProvidersState("loading");
    setProvidersError("");
    try {
      const list = await providersList();
      setProviders(list);
      setProvidersState("idle");
    } catch (error) {
      setProvidersState("error");
      setProvidersError(errorMessage(error));
    }
  }, []);

  useEffect(() => {
    void loadProviders();
  }, [loadProviders]);

  const applyActiveProvider = (provider: ProviderView) => {
    setBaseUrl(provider.baseUrl);
    setApiKey("");
    setModelFilter("");
    // An empty key makes the backend resolve the key stored for this provider.
    void loadModels({ baseUrl: provider.baseUrl, apiKey: "" });
  };

  const persistProviderForm = async (): Promise<ProviderView> => {
    if (!providerLabel.trim() || !providerBaseUrl.trim()) {
      throw new Error("Provider name and base URL are required.");
    }
    const isEditing = editingProviderId !== null;
    const wasActive = providers.find((p) => p.id === editingProviderId)?.active ?? false;
    const saved = await providerSave({
      id: editingProviderId,
      label: providerLabel.trim(),
      baseUrl: providerBaseUrl.trim(),
      apiKey: providerApiKey,
      activate: isEditing ? wasActive : true,
    });
    setEditingProviderId(null);
    setProviderLabel("");
    setProviderBaseUrl("");
    setProviderApiKey("");
    setShowProviderKey(false);
    setPendingProviderDelete(null);
    await loadProviders();
    if (saved.active) {
      applyActiveProvider(saved);
    }
    return saved;
  };

  const handleProviderSave = async () => {
    setProviderAction("saving");
    setProvidersError("");
    try {
      await persistProviderForm();
    } catch (error) {
      setProvidersError(errorMessage(error));
    } finally {
      setProviderAction("");
    }
  };

  const handleProviderActivate = async (id: string) => {
    setProviderAction(id);
    setProvidersError("");
    try {
      const activated = await providerActivate(id);
      await loadProviders();
      applyActiveProvider(activated);
    } catch (error) {
      setProvidersError(errorMessage(error));
    } finally {
      setProviderAction("");
    }
  };

  const handleProviderDelete = async (id: string) => {
    setPendingProviderDelete(null);
    setProviderAction(id);
    setProvidersError("");
    try {
      await providerDelete(id);
      await loadProviders();
    } catch (error) {
      setProvidersError(errorMessage(error));
    } finally {
      setProviderAction("");
    }
  };

  const markDirty = () => {
    setDirty(true);
    if (saveState === "saved" || saveState === "error") {
      setSaveState("idle");
      setSaveError("");
    }
  };

  const handleModeSelect = (nextMode: string) => {
    if (nextMode === mode) return;
    setMode(nextMode);
    markDirty();
  };

  const save = async () => {
    setSaveState("saving");
    setSaveError("");
    setProvidersError("");
    try {
      // The Provider form has its own explicit save button, but operators also
      // expect the dialog footer's "Save changes" to persist a filled provider
      // form. Save it first so the model picker never stays on an old endpoint.
      let effectiveBaseUrl = baseUrl;
      let effectiveApiKey = apiKey;
      if (providerFormHasInput) {
        const saved = await persistProviderForm();
        effectiveBaseUrl = saved.baseUrl;
        effectiveApiKey = "";
        setBaseUrl(saved.baseUrl);
        setApiKey("");
      }
      const normalizedUrl = normalizeProviderBaseUrl(
        resolveBaseUrlForApiKey(effectiveBaseUrl, effectiveApiKey),
      );
      if (normalizedUrl && normalizedUrl !== baseUrl) {
        setBaseUrl(normalizedUrl);
      }
      await settingsSaveExtended({
        workspace,
        retentionDays: parseBudgetInput(retentionDays, 36500),
        baseUrl: normalizedUrl || effectiveBaseUrl,
        apiKey: effectiveApiKey,
        defaultModel: model || null,
        timeoutMs: Math.max(1000, parseBudgetInput(timeoutMs)),
        mode,
        llmPlanning,
        budgets: {
          // `agent.max_steps` is validated at 200 on the Rust side.
          maxSteps: parseBudgetInput(maxSteps, 200),
          maxToolCalls: numOrZero(maxToolCalls),
          maxNetworkCalls: numOrZero(maxNetworkCalls),
          requestsPerMinute: numOrZero(rpm),
          maxTokens: numOrZero(maxTokens),
        },
        network: {
          allowProxy,
          proxyUrl,
          allowNetworkWrite,
          allowIntrusive,
        },
        externalTools: {
          enabled: toolsEnabled,
          autoDetect,
          browserAdapter,
        },
      });
      await useAppStore.getState().initialize();
      onSaved?.();
      void loadProviders();
      void loadModels({
        baseUrl: normalizedUrl || effectiveBaseUrl,
        apiKey: effectiveApiKey,
      });
      setDirty(false);
      setSaveState("saved");
    } catch (error) {
      setSaveState("error");
      setSaveError(errorMessage(error));
    }
  };

  const activeNav = NAV_ITEMS.find((item) => item.id === tab) ?? NAV_ITEMS[0];
  const unboundedBudgets = useMemo(() => {
    const entries: [string, string][] = [
      [maxSteps, "max steps"],
      [maxToolCalls, "max tool calls"],
      [maxNetworkCalls, "max network calls"],
      [rpm, "requests per minute"],
      [maxTokens, "max estimated tokens"],
    ];
    return entries
      .filter(([raw]) => parseBudgetInput(raw) === 0)
      .map(([, label]) => label);
  }, [maxSteps, maxToolCalls, maxNetworkCalls, rpm, maxTokens]);

  return (
    <Dialog title="Settings" onClose={onClose} className="settings-modal">
      <div className="settings-shell">
        <nav className="settings-sidebar" aria-label="Settings categories">
          <div className="settings-sidebar-brand">
            <Icon name="settings" size={15} />
            <span>Settings</span>
          </div>
          <div className="settings-nav-list" role="tablist" aria-orientation="vertical">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={tab === item.id}
                className={`settings-nav-item${tab === item.id ? " is-active" : ""}`}
                onClick={() => setTab(item.id)}
              >
                <Icon name={item.icon} size={14} />
                <span>{item.label}</span>
              </button>
            ))}
          </div>
        </nav>

        <div className="settings-content">
          <div className="settings-content-header">
            <div className="settings-content-heading">
              <h2>{activeNav.label}</h2>
              {activeNav.subtitle && <p>{activeNav.subtitle}</p>}
            </div>
            <button type="button" className="icon-button ghost" aria-label="Close settings" onClick={onClose}>
              <Icon name="close" size={16} />
            </button>
          </div>

          <div className="settings-content-body">
            {tab === "general" && (
              <div className="settings-form">
                <div className="field">
                  <span className="field-label">Tool activity logs</span>
                  <div className="segmented" role="group" aria-label="Tool activity logs">
                    <button
                      type="button"
                      className={viewMode === "normal" ? "is-active" : ""}
                      onClick={() => onViewModeChange("normal")}
                    >
                      <span>Hidden</span>
                    </button>
                    <button
                      type="button"
                      className={viewMode === "verbose" ? "is-active" : ""}
                      onClick={() => onViewModeChange("verbose")}
                    >
                      <Icon name="core" size={13} />
                      <span>Visible</span>
                    </button>
                  </div>
                </div>

                <label className="field">
                  <span className="field-label">Workspace directory</span>
                  <input
                    value={workspace}
                    onChange={(event) => { setWorkspace(event.target.value); markDirty(); }}
                    placeholder="./engagement"
                    spellCheck={false}
                  />
                </label>

                <div className="settings-grid-2">
                  <label className="field">
                    <span className="field-label">Audit retention (days)</span>
                    <input
                      type="number"
                      min={0}
                      max={36500}
                      value={retentionDays}
                      onChange={(event) => { setRetentionDays(event.target.value); markDirty(); }}
                      className="mono"
                    />
                    <span className="form-status">0 keeps history indefinitely.</span>
                  </label>
                  <div className="field">
                    <span className="field-label">Storage database</span>
                    <div className="readonly-field mono" title={settings.storagePath}>
                      {settings.storagePath}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {tab === "provider" && (
              <div className="settings-form">
                <div className="provider-list">
                  {providersState === "loading" && providers.length === 0 && (
                    <span className="form-status">Loading providers…</span>
                  )}
                  {providersState === "error" && (
                    <span className="form-status err">{providersError}</span>
                  )}
                  {providers.length === 0 && providersState === "idle" && (
                    <span className="form-status">
                      No providers yet. Add the LLM provider you use below.
                    </span>
                  )}
                  {providers.map((provider) => (
                    <div
                      key={provider.id}
                      className={`provider-row${provider.active ? " is-active" : ""}`}
                    >
                      <div className="provider-row-main">
                        <span className="provider-row-label">
                          {provider.label}
                          {provider.active && <span className="provider-badge">Active</span>}
                        </span>
                        <span className="provider-row-url mono">{provider.baseUrl}</span>
                        <span className="form-status">
                          {provider.apiKeySource === "env"
                            ? `Key: environment variable${provider.apiKeyHint ? ` (${provider.apiKeyHint})` : ""}`
                            : provider.apiKeySource === "literal"
                              ? "Key: stored on disk"
                              : "Key: not set — add it when editing"}
                        </span>
                      </div>
                      <div className="provider-row-actions">
                        {!provider.active && (
                          <button
                            type="button"
                            className="button"
                            onClick={() => void handleProviderActivate(provider.id)}
                            disabled={providerAction !== ""}
                          >
                            <Icon name="check" size={13} />
                            <span>Use</span>
                          </button>
                        )}
                        <button
                          type="button"
                          className="icon-button ghost"
                          aria-label={`Edit provider ${provider.label}`}
                          title="Edit provider"
                          onClick={() => startEditProvider(provider)}
                          disabled={providerAction !== ""}
                        >
                          <Icon name="edit" size={14} />
                        </button>
                        {pendingProviderDelete === provider.id ? (
                          <span
                            className="provider-confirm"
                            role="group"
                            aria-label={`Confirm deleting provider ${provider.label}`}
                            onKeyDown={(event) => {
                              if (event.key === "Escape") {
                                event.stopPropagation();
                                setPendingProviderDelete(null);
                              }
                            }}
                          >
                            <button
                              type="button"
                              className="button small"
                              autoFocus
                              onClick={() => setPendingProviderDelete(null)}
                            >
                              Cancel
                            </button>
                            <button
                              type="button"
                              className="button small danger"
                              disabled={providerAction !== ""}
                              onClick={() => void handleProviderDelete(provider.id)}
                            >
                              Delete
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            className="icon-button ghost danger"
                            aria-label={`Delete provider ${provider.label}`}
                            onClick={() => setPendingProviderDelete(provider.id)}
                            disabled={providerAction !== ""}
                          >
                            <Icon name="trash" size={14} />
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>

                <div className="field">
                  <div className="provider-form-heading">
                    <span className="field-label">
                      {editingProviderId ? "Edit provider" : "Add a provider"}
                    </span>
                    {editingProviderId && (
                      <button type="button" className="button small" onClick={cancelProviderEdit}>
                        Cancel
                      </button>
                    )}
                  </div>
                  <div className="settings-grid-2">
                    <label className="field">
                      <span className="field-sublabel">Name</span>
                      <input
                        value={providerLabel}
                        onChange={(event) => setProviderLabel(event.target.value)}
                        placeholder="OpenRouter"
                        spellCheck={false}
                      />
                    </label>
                    <label className="field">
                      <span className="field-sublabel">Base URL</span>
                      <input
                        value={providerBaseUrl}
                        onChange={(event) => setProviderBaseUrl(event.target.value)}
                        placeholder="https://openrouter.ai/api/v1"
                        spellCheck={false}
                        autoComplete="off"
                      />
                    </label>
                  </div>
                  <label className="field">
                    <span className="field-sublabel">API key</span>
                    <span className="field-input-wrap">
                      <input
                        type={showProviderKey ? "text" : "password"}
                        value={providerApiKey}
                        onChange={(event) => setProviderApiKey(event.target.value)}
                        placeholder={
                          editingProviderId
                            ? "Leave empty to keep the stored key"
                            : "sk-... or env:VAR"
                        }
                        spellCheck={false}
                        autoComplete="off"
                      />
                      <button
                        type="button"
                        className="icon-button field-icon-btn"
                        title={showProviderKey ? "Hide" : "Show"}
                        aria-label={showProviderKey ? "Hide API key" : "Show API key"}
                        onClick={() => setShowProviderKey(!showProviderKey)}
                      >
                        <Icon name={showProviderKey ? "eyeOff" : "eye"} size={15} />
                      </button>
                    </span>
                  </label>
                  <button
                    type="button"
                    className="button primary"
                    onClick={() => void handleProviderSave()}
                    disabled={providerAction === "saving"}
                  >
                    <Icon name="plus" size={14} />
                    <span>
                      {providerAction === "saving"
                        ? "Saving…"
                        : editingProviderId
                          ? "Update provider"
                          : "Save provider"}
                    </span>
                  </button>
                  {providersError && providersState !== "error" && (
                    <span className="form-status err">{providersError}</span>
                  )}
                </div>

                <label className="field">
                  <span className="field-label">Request timeout (ms)</span>
                  <input
                    type="number"
                    min={1000}
                    step={1000}
                    value={timeoutMs}
                    onChange={(event) => { setTimeoutMs(event.target.value); markDirty(); }}
                    className="mono"
                  />
                </label>
              </div>
            )}

            {tab === "model" && (
              <div className="model-page">
                <div className="model-search-row">
                  <span className="field-input-wrap">
                    <input
                      type="search"
                      aria-label="Search models"
                      value={modelFilter}
                      onChange={(event) => setModelFilter(event.target.value)}
                      placeholder="Search models"
                      spellCheck={false}
                      autoComplete="off"
                    />
                    <button
                      type="button"
                      className="icon-button field-icon-btn"
                      aria-label="Refresh models"
                      onClick={() => void loadModels({ baseUrl, apiKey })}
                      disabled={modelsState === "loading"}
                    >
                      <Icon name="refresh" size={15} />
                    </button>
                  </span>
                </div>

                <div className="model-context">
                  {activeProvider ? (
                    <span className="form-status">
                      Active provider: {activeProvider.label}
                      {" · "}
                      <span className="mono">{activeProvider.baseUrl}</span>
                    </span>
                  ) : providersState === "loading" ? (
                    <span className="form-status">Loading providers…</span>
                  ) : (
                    <span className="form-status warn">
                      No active provider yet. Add one in Provider and save it.
                    </span>
                  )}
                </div>

                {modelsState === "error" && (
                  <div className="model-error-row">
                    <span className="form-status err">
                      {modelsError || "Could not load models."}
                    </span>
                    <button
                      type="button"
                      className="button small"
                      onClick={() => void loadModels({ baseUrl, apiKey })}
                    >
                      Retry
                    </button>
                  </div>
                )}

                {pinnedModel && (
                  <div className="model-row is-pinned">
                    <span className="model-row-name mono">{pinnedModel}</span>
                    <button
                      type="button"
                      className="icon-button ghost"
                      aria-label={`Unpin ${pinnedModel}`}
                      onClick={() => unpinModel()}
                    >
                      <Icon name="close" size={14} />
                    </button>
                  </div>
                )}

                <div className="model-list" role="listbox" aria-label="Models">
                  {modelsState === "loading" && <div className="model-empty">Loading…</div>}
                  {modelsState === "idle" && searchResults.length === 0 && (
                    <div className="model-empty">
                      {models.length === 0 ? (
                        <>
                          <span>No models available.</span>
                          <span>
                            Check the active provider base URL and API key, then press refresh.
                          </span>
                        </>
                      ) : (
                        "No models match your search."
                      )}
                    </div>
                  )}
                  {searchResults.map((id) => (
                    <button
                      key={id}
                      type="button"
                      role="option"
                      aria-selected={false}
                      className="model-row"
                      onClick={() => pinModel(id)}
                    >
                      <span className="model-row-name mono">{id}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {tab === "policy" && (
              <div className="settings-form">
                {mode === "full_auto" && unboundedBudgets.length > 0 && (
                  <div className="notice notice-warning" role="alert">
                    <Icon name="alert" size={14} />
                    <span>
                      Full auto is selected with no limit for {unboundedBudgets.join(", ")}.
                      Set explicit ceilings (0 = unlimited) before starting an unattended
                      engagement.
                    </span>
                  </div>
                )}
                <div className="field">
                  <span className="field-label">Approval policy</span>
                  <div className="segmented" role="group" aria-label="Approval policy">
                    <button
                      type="button"
                      className={mode === "ask" ? "is-active" : ""}
                      onClick={() => handleModeSelect("ask")}
                    >
                      <Icon name="shield" size={13} />
                      <span>Ask</span>
                    </button>
                    <button
                      type="button"
                      className={mode === "full_auto" ? "is-active" : ""}
                      onClick={() => handleModeSelect("full_auto")}
                    >
                      <span>Full auto</span>
                    </button>
                  </div>
                  <span className="form-status">
                    {mode === "ask"
                      ? "Confirm before write-adjacent or risky tool calls."
                      : "Run within the active policy without per-call prompts."}
                  </span>
                </div>

                <SwitchRow
                  label="LLM-assisted planning"
                  desc="Allow the model to propose next WSTG catalog steps under deterministic harness checks."
                  checked={llmPlanning}
                  onChange={(value) => { setLlmPlanning(value); markDirty(); }}
                />

                <div className="field">
                  <span className="field-label">Session budgets (0 = unlimited)</span>
                  <div className="settings-grid-2">
                    <label className="field">
                      <span className="field-sublabel">Max steps</span>
                      <input
                        type="number"
                        min={0}
                        aria-label="Max steps"
                        value={maxSteps}
                        onChange={(event) => { setMaxSteps(event.target.value); markDirty(); }}
                        className="mono"
                      />
                    </label>
                    <label className="field">
                      <span className="field-sublabel">Max tool calls</span>
                      <input
                        type="number"
                        min={0}
                        aria-label="Max tool calls"
                        value={maxToolCalls}
                        onChange={(event) => { setMaxToolCalls(event.target.value); markDirty(); }}
                        className="mono"
                      />
                    </label>
                    <label className="field">
                      <span className="field-sublabel">Max network calls</span>
                      <input
                        type="number"
                        min={0}
                        aria-label="Max network calls"
                        value={maxNetworkCalls}
                        onChange={(event) => { setMaxNetworkCalls(event.target.value); markDirty(); }}
                        className="mono"
                      />
                    </label>
                    <label className="field">
                      <span className="field-sublabel">Requests / min (RPM)</span>
                      <input
                        type="number"
                        min={0}
                        aria-label="Requests per minute"
                        value={rpm}
                        onChange={(event) => { setRpm(event.target.value); markDirty(); }}
                        className="mono"
                      />
                    </label>
                  </div>
                  <label className="field">
                    <span className="field-sublabel">Max estimated tokens</span>
                    <input
                      type="number"
                      min={0}
                      step={1000}
                      aria-label="Max estimated tokens"
                      value={maxTokens}
                      onChange={(event) => { setMaxTokens(event.target.value); markDirty(); }}
                      className="mono"
                    />
                  </label>
                </div>
              </div>
            )}

            {tab === "scope" && (
              <div className="settings-form">
                <div className="settings-inline-note">
                  <Icon name="shield" size={14} />
                  <span>
                    Scope & Rules of Engagement are configured <strong>per session</strong> inside the{" "}
                    <strong>Scope & Report</strong> drawer (<kbd>Ctrl+J</kbd>) so global defaults never block new discussions.
                  </span>
                </div>

                <SwitchRow
                  label="Route traffic through HTTP proxy"
                  desc="Off by default to preserve DNS pinning. Enable only for a trusted local proxy like Burp."
                  checked={allowProxy}
                  onChange={(value) => { setAllowProxy(value); markDirty(); }}
                />

                {allowProxy && (
                  <label className="field">
                    <span className="field-label">Proxy URL</span>
                    <input
                      value={proxyUrl}
                      onChange={(event) => { setProxyUrl(event.target.value); markDirty(); }}
                      placeholder="http://127.0.0.1:8080"
                      className="mono"
                      spellCheck={false}
                    />
                  </label>
                )}

                <SwitchRow
                  label="Allow network writes"
                  desc="Permit state-mutating HTTP methods (POST, PUT, PATCH, DELETE) when in scope."
                  checked={allowNetworkWrite}
                  onChange={(value) => { setAllowNetworkWrite(value); markDirty(); }}
                />

                <SwitchRow
                  label="Allow intrusive checks"
                  desc="Keep disabled unless explicitly authorized in the engagement brief."
                  checked={allowIntrusive}
                  onChange={(value) => { setAllowIntrusive(value); markDirty(); }}
                />
              </div>
            )}

            {tab === "tools" && (
              <div className="settings-form">
                <SwitchRow
                  label="Enable external tools"
                  desc="Allow BugFound to invoke configured browser and security scanner adapters."
                  checked={toolsEnabled}
                  onChange={(value) => { setToolsEnabled(value); markDirty(); }}
                />

                <SwitchRow
                  label="Auto-detect installed adapters"
                  desc="Discover local Chrome MCP, Playwright, and CLI binaries automatically on startup."
                  checked={autoDetect}
                  onChange={(value) => { setAutoDetect(value); markDirty(); }}
                />

                <div className="field">
                  <span className="field-label">Browser automation adapter</span>
                  <div className="segmented" role="group" aria-label="Browser automation adapter">
                    {BROWSER_ADAPTERS.map((option) => (
                      <button
                        key={option.value}
                        type="button"
                        className={browserAdapter === option.value ? "is-active" : ""}
                        onClick={() => { setBrowserAdapter(option.value); markDirty(); }}
                      >
                        <span>{option.label}</span>
                      </button>
                    ))}
                  </div>
                  <span className="form-status">
                    All browser adapters remain gated by active scope, ROE, and network-write policy.
                  </span>
                </div>
              </div>
            )}

            {tab === "shortcuts" && (
              <div className="shortcut-list">
                {SHORTCUTS.map(([key, label]) => (
                  <div className="shortcut-row" key={key}>
                    <span>{label}</span>
                    <kbd>{key}</kbd>
                  </div>
                ))}
              </div>
            )}
          </div>

          {tab !== "shortcuts" && (
            <div className="settings-content-footer">
              <div className="settings-footer-status">
                {saveState === "saved" && !dirty && !providerFormHasInput && (
                  <span className="form-status ok">
                    <Icon name="check" size={13} /> Saved
                  </span>
                )}
                {saveState === "error" && (
                  <span className="form-status err">
                    <Icon name="alert" size={13} /> {saveError}
                  </span>
                )}
                {(dirty || providerFormHasInput) &&
                  saveState !== "saving" &&
                  saveState !== "error" && (
                    <span className="form-status warn">
                      {providerFormHasInput ? "Unsaved provider" : "Unsaved changes"}
                    </span>
                  )}
              </div>
              <div className="settings-footer-actions">
                <button type="button" className="button" onClick={onClose}>Close</button>
                <button
                  type="button"
                  className="button primary"
                  onClick={() => void save()}
                  disabled={
                    (!dirty && !providerFormHasInput) ||
                    saveState === "saving" ||
                    providerAction === "saving"
                  }
                >
                  <Icon name="check" size={14} />
                  <span>{saveState === "saving" ? "Saving…" : "Save changes"}</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </Dialog>
  );
}

function SwitchRow({
  label,
  desc,
  checked,
  onChange,
}: {
  label: string;
  desc: string;
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="switch-row">
      <div className="switch-copy">
        <span className="switch-label">{label}</span>
        <span className="switch-desc">{desc}</span>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        className={`switch-control${checked ? " is-checked" : ""}`}
        onClick={() => onChange(!checked)}
      >
        <span className="switch-thumb" aria-hidden="true" />
      </button>
    </div>
  );
}
