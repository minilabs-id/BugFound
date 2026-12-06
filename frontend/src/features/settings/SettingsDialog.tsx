import { useState } from "react";
import { Icon, type IconName } from "../../components/Icon";
import { settingsSave } from "../../lib/ipc";
import { errorMessage } from "../../lib/runtimeEvents";
import type { SettingsSnapshot } from "../../lib/types";
import { useAppStore, type Theme } from "../../state/appStore";

interface Props {
  settings: SettingsSnapshot;
  theme: Theme;
  setTheme: (theme: Theme) => void;
  onClose: () => void;
}

type SaveState = "idle" | "saving" | "saved" | "error";

const THEMES: { value: Theme; icon: IconName; label: string }[] = [
  { value: "system", icon: "monitor", label: "System" },
  { value: "light", icon: "sun", label: "Light" },
  { value: "dark", icon: "moon", label: "Dark" },
];

/**
 * Provider credentials and appearance only. The model picker lives in the
 * control row next to the composer, so it is not repeated here.
 */
export function SettingsDialog({ settings, theme, setTheme, onClose }: Props) {
  const [baseUrl, setBaseUrl] = useState(settings.baseUrl || "https://api.openai.com");
  const [apiKey, setApiKey] = useState(settings.apiKeyHint);
  const [showKey, setShowKey] = useState(false);
  const [saveState, setSaveState] = useState<SaveState>("idle");
  const [saveError, setSaveError] = useState("");

  const save = async () => {
    setSaveState("saving");
    setSaveError("");
    try {
      await settingsSave(baseUrl, apiKey, settings.defaultModel ?? null);
      await useAppStore.getState().initialize();
      setSaveState("saved");
    } catch (error) {
      setSaveState("error");
      setSaveError(errorMessage(error));
    }
  };

  return (
    <div className="dialog-backdrop" role="presentation" onClick={onClose}>
      <section
        className="settings-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Settings"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="dialog-header">
          <div className="dialog-title">
            <Icon name="settings" size={17} />
            <h2>Settings</h2>
          </div>
          <button type="button" className="icon-button ghost" aria-label="Close settings" onClick={onClose}>
            <Icon name="close" size={16} />
          </button>
        </div>

        <div className="settings-form">
          <label className="field">
            <span className="field-label"><Icon name="link" size={14} /> Base URL</span>
            <input value={baseUrl} onChange={(event) => setBaseUrl(event.target.value)} placeholder="https://api.openai.com" spellCheck={false} autoComplete="off" />
          </label>

          <label className="field">
            <span className="field-label"><Icon name="key" size={14} /> API key</span>
            <span className="field-input-wrap">
              <input
                type={showKey ? "text" : "password"}
                value={apiKey}
                onChange={(event) => setApiKey(event.target.value)}
                placeholder={settings.apiKeySource === "literal" ? "••••••••" : "env:OPENAI_API_KEY"}
                spellCheck={false}
                autoComplete="off"
              />
              <button
                type="button"
                className="icon-button ghost"
                title={showKey ? "Hide" : "Show"}
                aria-label={showKey ? "Hide API key" : "Show API key"}
                onClick={() => setShowKey(!showKey)}
              >
                <Icon name={showKey ? "eyeOff" : "eye"} size={15} />
              </button>
            </span>
            {settings.apiKeySource === "literal" && (
              <span className="form-status err">A literal key is stored on disk. Prefer env:VAR.</span>
            )}
          </label>

          <div className="field">
            <span className="field-label"><Icon name="monitor" size={14} /> Theme</span>
            <div className="segmented">
              {THEMES.map((option) => (
                <button
                  key={option.value}
                  type="button"
                  className={theme === option.value ? "is-active" : ""}
                  title={option.label}
                  aria-label={`Theme ${option.label}`}
                  onClick={() => setTheme(option.value)}
                >
                  <Icon name={option.icon} size={15} />
                </button>
              ))}
            </div>
          </div>

          {saveState === "saved" && <p className="form-status ok"><Icon name="check" size={13} /> Saved.</p>}
          {saveState === "error" && <p className="form-status err"><Icon name="alert" size={13} /> {saveError}</p>}
        </div>

        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose}>Cancel</button>
          <button type="button" className="button primary" onClick={() => void save()} disabled={saveState === "saving"}>
            <Icon name="check" size={14} /> {saveState === "saving" ? "Saving…" : "Save"}
          </button>
        </div>
      </section>
    </div>
  );
}
