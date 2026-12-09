import { useState } from "react";
import { Dialog } from "../../components/Dialog";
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
 *
 * The key field is write-only: the renderer never receives a stored key, so the
 * field starts empty with a status line saying what is already configured, and
 * an untouched field keeps whatever is on disk.
 */
export function SettingsDialog({ settings, theme, setTheme, onClose }: Props) {
  const [baseUrl, setBaseUrl] = useState(settings.baseUrl || "https://api.openai.com");
  const [apiKey, setApiKey] = useState(
    settings.apiKeySource === "env" ? settings.apiKeyHint : "",
  );
  const [showKey, setShowKey] = useState(false);
  const [saveState, setSaveState] = useState<SaveState>("idle");
  const [saveError, setSaveError] = useState("");

  const save = async () => {
    setSaveState("saving");
    setSaveError("");
    try {
      const key = apiKey.trim();
      // An untouched field keeps whatever is stored: the renderer never sees it.
      await settingsSave(baseUrl, key, settings.defaultModel ?? null, key.length === 0);
      await useAppStore.getState().initialize();
      setSaveState("saved");
    } catch (error) {
      setSaveState("error");
      setSaveError(errorMessage(error));
    }
  };

  const keyStatus =
    settings.apiKeySource === "env"
      ? `Reading ${settings.apiKeyHint || "the environment variable"}. Clear the field to keep it.`
      : settings.apiKeySource === "literal"
        ? "A key is stored in the config file. Clear the field to keep it."
        : "No key is configured yet.";

  return (
    <Dialog
      title="Settings"
      icon={<Icon name="settings" size={17} />}
      onClose={onClose}
      actions={
        <>
          <button type="button" className="button" onClick={onClose}>
            Close
          </button>
          <button
            type="button"
            className="button primary"
            onClick={() => void save()}
            disabled={saveState === "saving"}
          >
            <Icon name="check" size={14} /> {saveState === "saving" ? "Saving…" : "Save"}
          </button>
        </>
      }
    >
      <div className="settings-form">
        <label className="field">
          <span className="field-label">
            <Icon name="link" size={14} /> Base URL
          </span>
          <input
            value={baseUrl}
            onChange={(event) => setBaseUrl(event.target.value)}
            placeholder="https://api.openai.com"
            spellCheck={false}
            autoComplete="off"
          />
        </label>

        <label className="field">
          <span className="field-label">
            <Icon name="key" size={14} /> API key
          </span>
          <span className="field-input-wrap">
            <input
              type={showKey ? "text" : "password"}
              value={apiKey}
              onChange={(event) => setApiKey(event.target.value)}
              placeholder={settings.apiKeySource === "missing" ? "sk-… or env:OPENAI_API_KEY" : "Unchanged"}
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
          <span className={`form-hint${settings.apiKeySource === "literal" ? " is-warn" : ""}`}>
            {keyStatus}
            {settings.apiKeySource === "literal" && " Prefer env:VAR so the secret stays out of the file."}
          </span>
        </label>

        <div className="field">
          <span className="field-label">
            <Icon name="monitor" size={14} /> Theme
          </span>
          <div className="segmented">
            {THEMES.map((option) => (
              <button
                key={option.value}
                type="button"
                className={theme === option.value ? "is-active" : ""}
                title={option.label}
                aria-label={`Theme ${option.label}`}
                aria-pressed={theme === option.value}
                onClick={() => setTheme(option.value)}
              >
                <Icon name={option.icon} size={15} />
              </button>
            ))}
          </div>
        </div>

        {saveState === "saved" && (
          <p className="form-status ok">
            <Icon name="check" size={13} /> Saved.
          </p>
        )}
        {saveState === "error" && (
          <p className="form-status err">
            <Icon name="alert" size={13} /> {saveError}
          </p>
        )}
      </div>
    </Dialog>
  );
}
