import { useCallback, useEffect, useRef, useState } from "react";
import { applyTheme, useAppStore, type Theme } from "./state/appStore";
import { Icon, type IconName } from "./components/Icon";
import {
  engagementStart,
  findingsList,
  modelsList,
  pendingApprovals,
  runtimeChat,
  runtimeChatSend,
  runtimeDecide,
  runtimeStatus,
  runtimeStop,
  sessionDelete,
  sessionCreate,
  sessionHistory,
  runtimeSteer,
  settingsSave,
} from "./lib/ipc";
import type { RuntimeEvent } from "./lib/types";
import type { ApprovalSummary, FindingSummary } from "./lib/types";
import {
  applyRuntimeEvent,
  errorMessage,
  type RuntimeUiState,
} from "./lib/runtimeEvents";
import { formatBudget } from "./lib/format";
import "./styles/tokens.css";
import "./styles/global.css";

interface SettingsDraft {
  baseUrl: string;
  apiKey: string;
  model: string;
}

type SaveState = "idle" | "saving" | "saved" | "error";

const THEME_ICONS: { value: Theme; icon: IconName; label: string }[] = [
  { value: "system", icon: "monitor", label: "Sistem" },
  { value: "light", icon: "sun", label: "Terang" },
  { value: "dark", icon: "moon", label: "Gelap" },
];

export default function App() {
  const connection = useAppStore((s) => s.connection);
  const snapshot = useAppStore((s) => s.snapshot);
  const error = useAppStore((s) => s.error);
  const theme = useAppStore((s) => s.theme);
  const initialize = useAppStore((s) => s.initialize);
  const setTheme = useAppStore((s) => s.setTheme);

  useEffect(() => {
    void initialize();
  }, [initialize]);

  useEffect(() => {
    applyTheme(theme);
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => applyTheme(theme);
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, [theme]);

  const workspace = snapshot?.settings.workspace ?? ".";
  const firstSession = snapshot?.sessions[0]?.id ?? null;

  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [input, setInput] = useState("");
  const [selectedSession, setSelectedSession] = useState<string | null>(null);
  /** True until the next message creates a brand-new session. */
  const [pendingNew, setPendingNew] = useState(false);
  const [runtime, setRuntime] = useState<RuntimeUiState>({
    status: { activeSession: null, busy: false },
    events: [],
  });
  const [approvals, setApprovals] = useState<ApprovalSummary[]>([]);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [draft, setDraft] = useState<SettingsDraft>({ baseUrl: "", apiKey: "", model: "" });
  const [showKey, setShowKey] = useState(false);
  const [saveState, setSaveState] = useState<SaveState>("idle");
  const [saveError, setSaveError] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [modelsState, setModelsState] = useState<"idle" | "loading" | "error">("idle");
  const [messages, setMessages] = useState<{ role: string; text: string }[]>([]);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [creatingSession, setCreatingSession] = useState(false);
  const [stopping, setStopping] = useState(false);
  const timelineRef = useRef<HTMLDivElement>(null);
  /** Guards against `runtime_status` polling clearing an optimistic turn. */
  const turnActiveRef = useRef(false);
  const turnSessionRef = useRef<string | null>(null);

  const { status: runStatus, events } = runtime;
  const showRail = findings.length > 0 || approvals.length > 0;
  const activeSession = pendingNew
    ? null
    : (selectedSession ?? runStatus.activeSession ?? firstSession);
  const latestError = events
    .slice()
    .reverse()
    .find(
      (event): event is Extract<RuntimeEvent, { kind: "error" }> =>
        event.kind === "error",
    );

  const handleEvent = useCallback((event: RuntimeEvent) => {
    if (event.kind === "started") {
      turnActiveRef.current = true;
      turnSessionRef.current = event.sessionId;
      setSelectedSession(event.sessionId);
      setPendingNew(false);
      setMessages([]);
    }
    if (event.kind === "finished" || event.kind === "error") {
      turnActiveRef.current = false;
      turnSessionRef.current = null;
      setStopping(false);
    }
    if (event.kind === "finished" && event.text.trim()) {
      setMessages((current) => [...current, { role: "assistant", text: event.text }]);
    }
    setRuntime((current) => applyRuntimeEvent(current, event));
  }, []);

  /** All renderer-side failures surface as a visible, deduplicated error event. */
  const reportError = useCallback(
    (
      error: unknown,
      options: { sessionId?: string | null; preserveStatus?: boolean } = {},
    ) => {
      const event: RuntimeEvent = {
        kind: "error",
        text: errorMessage(error),
        ...(options.sessionId ? { sessionId: options.sessionId } : {}),
      };
      if (!options.preserveStatus) {
        turnActiveRef.current = false;
        turnSessionRef.current = null;
        setStopping(false);
      }
      setRuntime((current) => {
        const last = current.events[current.events.length - 1];
        if (last?.kind === "error" && last.text === event.text) return current;
        return options.preserveStatus
          ? { ...current, events: [...current.events.slice(-40), event] }
          : applyRuntimeEvent(current, event);
      });
    },
    [],
  );

  useEffect(() => {
    const timer = window.setInterval(() => {
      runtimeStatus()
        .then((status) =>
          setRuntime((current) => {
            // The worker may not have set `busy` yet while our optimistic turn
            // is in flight. Never let a stale poll flip the composer back to
            // "send" mid-turn.
            if (turnActiveRef.current && !status.busy) {
              return {
                ...current,
                status: { ...current.status, activeSession: status.activeSession ?? current.status.activeSession },
              };
            }
            return { ...current, status };
          }),
        )
        .catch((error: unknown) => reportError(error, { preserveStatus: true }));
      pendingApprovals()
        .then(setApprovals)
        .catch((error: unknown) => reportError(error, { preserveStatus: true }));
    }, 1500);
    return () => window.clearInterval(timer);
  }, [reportError]);

  // Load the conversation whenever the active session changes, including on
  // first paint. The old UI showed an empty timeline until a manual click.
  useEffect(() => {
    let active = true;
    if (!activeSession) {
      setMessages([]);
      return;
    }
    sessionHistory(activeSession)
      .then((items) => {
        if (active) setMessages(tidyMessages(items));
      })
      .catch(() => {
        if (active) setMessages([]);
      });
    return () => {
      active = false;
    };
  }, [activeSession]);

  useEffect(() => {
    const node = timelineRef.current;
    if (node) node.scrollTop = node.scrollHeight;
  }, [messages, runStatus.busy]);

  useEffect(() => {
    let active = true;
    if (!activeSession) {
      setFindings([]);
      return;
    }
    findingsList(activeSession)
      .then((items) => {
        if (active) setFindings(items);
      })
      .catch((error: unknown) => {
        if (active) {
          setFindings([]);
          reportError(error, { preserveStatus: true });
        }
      });
    return () => {
      active = false;
    };
  }, [activeSession, reportError]);

  const dismissError = () => {
    setRuntime((current) => {
      const index = current.events.map((event) => event.kind).lastIndexOf("error");
      return index < 0
        ? current
        : { ...current, events: current.events.filter((_, i) => i !== index) };
    });
  };

  /** Create and persist the session immediately, not on the first message. */
  const newSession = async () => {
    if (creatingSession) return;
    setCreatingSession(true);
    setInput("");
    setRuntime({ status: { activeSession: null, busy: false }, events: [] });
    try {
      const id = await sessionCreate();
      await initialize();
      setSelectedSession(id);
      setPendingNew(false);
      setMessages([]);
    } catch (error: unknown) {
      reportError(error);
      setPendingNew(true);
      setSelectedSession(null);
    } finally {
      setCreatingSession(false);
    }
  };

  /** One primary control: send when idle, stop the active turn when busy. */
  const submit = () => {
    if (runStatus.busy) {
      const session = turnSessionRef.current ?? activeSession;
      if (session) {
        setStopping(true);
        runtimeStop(session).catch((error: unknown) => reportError(error, { sessionId: session }));
      } else {
        // Turn has not reached the worker yet; cancel it locally.
        turnActiveRef.current = false;
        turnSessionRef.current = null;
        setRuntime((current) => ({ ...current, status: { ...current.status, busy: false } }));
      }
      return;
    }
    const text = input.trim();
    if (!text) return;
    setInput("");
    // Optimistic busy: runtime commands are queued, so the Started event may
    // arrive a tick later and the composer must not accept a second command.
    turnActiveRef.current = true;
    turnSessionRef.current = activeSession;
    setStopping(false);
    setRuntime((current) => ({
      ...current,
      status: { ...current.status, busy: true },
    }));
    setPendingNew(false);
    const request = activeSession
      ? runtimeChatSend(activeSession, text, workspace, handleEvent)
      : runtimeChat(text, handleEvent);
    request.catch((error: unknown) => reportError(error, { sessionId: activeSession }));
  };

  const startEngagement = () => {
    const url = input.trim();
    if (!url || runStatus.busy) return;
    setInput("");
    turnActiveRef.current = true;
    setStopping(false);
    setRuntime((current) => ({
      ...current,
      status: { ...current.status, busy: true },
    }));
    setPendingNew(false);
    engagementStart(url, workspace, handleEvent).catch((error: unknown) => reportError(error));
  };

  const steer = () => {
    const session = turnSessionRef.current ?? activeSession;
    const text = input.trim();
    if (!session || !text) return;
    runtimeSteer(session, text).catch((error: unknown) =>
      reportError(error, { sessionId: session }),
    );
    setInput("");
  };

  /** Two-step delete: first click arms, second click removes. */
  const deleteSession = async (id: string) => {
    if (pendingDelete !== id) {
      setPendingDelete(id);
      return;
    }
    setPendingDelete(null);
    try {
      await sessionDelete(id);
      if (activeSession === id) {
        setSelectedSession(null);
        setPendingNew(true);
        setMessages([]);
      }
      await initialize();
    } catch (error: unknown) {
      reportError(error);
    }
  };

  const decide = (approval: ApprovalSummary, decision: "approve" | "deny") => {
    turnActiveRef.current = true;
    turnSessionRef.current = approval.sessionId;
    setStopping(false);
    setRuntime((current) => ({
      ...current,
      status: { activeSession: approval.sessionId, busy: true },
    }));
    runtimeDecide(approval.sessionId, decision, handleEvent).catch((error: unknown) =>
      reportError(error, { sessionId: approval.sessionId }),
    );
  };

  const loadModels = useCallback(async () => {
    setModelsState("loading");
    try {
      setModels(await modelsList());
      setModelsState("idle");
    } catch {
      setModels([]);
      setModelsState("error");
    }
  }, []);

  const openSettings = () => {
    void loadModels();
    setDraft({
      baseUrl: snapshot?.settings.baseUrl ?? "https://api.openai.com",
      // Only an env reference is safe to show. A literal key stays write-only.
      apiKey: snapshot?.settings.apiKeyHint ?? "",
      model: snapshot?.settings.defaultModel ?? "",
    });
    setShowKey(false);
    setSaveState("idle");
    setSaveError("");
    setSettingsOpen(true);
  };

  const saveSettings = async () => {
    setSaveState("saving");
    setSaveError("");
    try {
      await settingsSave(draft.baseUrl, draft.apiKey, draft.model || null);
      await initialize();
      void loadModels();
      setSaveState("saved");
    } catch (err) {
      setSaveState("error");
      setSaveError(errorMessage(err));
    }
  };

  return (
    <div className={`app-shell${showRail ? "" : " no-rail"}`}>
      <aside className="sidebar" aria-label="Sesi">
        <div className="brand">
          <span className="brand-mark"><Icon name="brand" size={18} /></span>
          <span className="brand-name">BugFound</span>
        </div>

        <button className="new-session" type="button" onClick={() => void newSession()} disabled={creatingSession}>
          <Icon name="plus" size={16} />
          <span>Sesi baru</span>
        </button>

        <div className="sidebar-section">
          <div className="section-label">
            <Icon name="clock" size={12} /> Terbaru
          </div>
          {snapshot?.sessions.length ? (
            <ul className="session-list">
              {snapshot.sessions.map((session) => {
                const selected = session.id === activeSession;
                return (
                  <li className="session-row" key={session.id}>
                    <button
                      type="button"
                      className={`session-item${selected ? " is-selected" : ""}`}
                      aria-current={selected ? "true" : undefined}
                      onClick={() => {
                        setPendingNew(false);
                        setSelectedSession(session.id);
                      }}
                      title={session.title}
                    >
                      <span className={`state-dot state-${session.state}`} aria-hidden="true" />
                      <span className="session-title">{session.title}</span>
                    </button>
                    <button
                      type="button"
                      className={`icon-button ghost session-delete${pendingDelete === session.id ? " is-armed" : ""}`}
                      title={pendingDelete === session.id ? "Konfirmasi hapus" : "Hapus sesi"}
                      aria-label={pendingDelete === session.id ? "Konfirmasi hapus sesi" : "Hapus sesi"}
                      onClick={() => void deleteSession(session.id)}
                    >
                      <Icon name={pendingDelete === session.id ? "check" : "trash"} size={13} />
                    </button>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="sidebar-empty">Belum ada sesi.</p>
          )}
        </div>

        <div className="sidebar-footer">
          <button className="nav-button" type="button" onClick={openSettings}>
            <Icon name="settings" size={16} />
            <span>Pengaturan</span>
          </button>
        </div>
      </aside>

      <main className="workspace">
        <header className="session-header">
          <span className="header-spacer" />
          <ConnectionPill connection={connection} />
        </header>

        {snapshot?.startupWarnings.map((warning, index) => (
          <div className="notice notice-warning" role="alert" key={index}>
            <Icon name="alert" size={14} />
            <span>{warning}</span>
          </div>
        ))}

        {latestError && (
          <div className="notice notice-error" role="alert">
            <Icon name="alert" size={14} />
            <span>{summarizeError(latestError.text)}</span>
            <button
              type="button"
              className="icon-button ghost"
              title="Salin detail error"
              aria-label="Salin detail error"
              onClick={() => void navigator.clipboard.writeText(latestError.text)}
            >
              <Icon name="link" size={14} />
            </button>
            <button
              type="button"
              className="icon-button ghost"
              aria-label="Tutup pesan error"
              onClick={dismissError}
            >
              <Icon name="close" size={14} />
            </button>
          </div>
        )}

        <section className="timeline" aria-live="polite" ref={timelineRef}>
          {connection === "error" ? (
            <div className="empty-state error-state">
              <Icon name="alert" size={32} />
              <h1>Koneksi ke core gagal</h1>
              <p>{error}</p>
            </div>
          ) : messages.length > 0 ? (
            <div className="message-list">
              {messages.map((message, index) => {
                const isTool = message.text.startsWith("Gagal tool");
                return (
                  <div key={index} className={`message message-${isTool ? "tool" : message.role}`}>
                    {!isTool && (
                      <span className="message-icon">
                        <Icon name={message.role === "user" ? "sessions" : "brand"} size={14} />
                      </span>
                    )}
                    <div className="message-text"><MessageText text={message.text} /></div>
                  </div>
                );
              })}
              {runStatus.busy && (stopping ? (
                <div className="message message-tool">Menghentikan…</div>
              ) : (
                <div className="message message-assistant typing" aria-label="Menjawab">
                  <span /><span /><span />
                </div>
              ))}
            </div>
          ) : (
            <div className="empty-state">
              <span className="empty-icon"><Icon name="brand" size={28} /></span>
            </div>
          )}
        </section>

        <footer className="composer">
          <div className="control-row">
            <span className="chip" title="Model aktif">
              <Icon name="model" size={12} /> {snapshot?.settings.defaultModel || "auto"}
            </span>
          </div>
          <div className="composer-box">
            <input
              className="composer-input"
              value={input}
              onChange={(event) => setInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") submit();
              }}
              placeholder="Kirim pesan…"
              aria-label="Kirim pesan ke BugFound"
            />
            <button
              className={`icon-button ${runStatus.busy ? "danger" : "primary"}`}
              type="button"
              title={stopping ? "Menghentikan" : runStatus.busy ? "Hentikan" : "Kirim"}
              aria-label={stopping ? "Menghentikan sesi" : runStatus.busy ? "Hentikan sesi" : "Kirim pesan"}
              onClick={submit}
              disabled={stopping || (!runStatus.busy && !input.trim())}
            >
              <Icon name={runStatus.busy ? "stop" : "send"} size={16} />
            </button>
            <button className="icon-button" type="button" title="Mulai engagement" aria-label="Mulai engagement" onClick={startEngagement} disabled={runStatus.busy || !input.trim()}>
              <Icon name="target" size={16} />
            </button>
            <button className="icon-button" type="button" title="Arahkan sesi" aria-label="Arahkan sesi" onClick={steer} disabled={!runStatus.busy || !activeSession || !input.trim()}>
              <Icon name="steer" size={16} />
            </button>
          </div>
        </footer>
      </main>

      {showRail && (
        <aside className="rail" aria-label="Detail sesi">
          {findings.length > 0 && (
            <RailCard title="Temuan" icon="finding">
              {findings.map((finding) => (
                <div className="finding-row" key={finding.id}>
                  <span className="finding-title">{finding.title}</span>
                  <span className="finding-verdict">
                    {finding.verdict} · {finding.confidence}
                  </span>
                  {finding.tlpLabel && <span className="finding-tlp">{finding.tlpLabel}</span>}
                </div>
              ))}
            </RailCard>
          )}
          {approvals.length > 0 && (
            <RailCard title="Perlu keputusan" icon="alert">
              {approvals.map((approval) => (
                <div className="approval-card" key={approval.id}>
                  <div className="approval-tool">
                    <Icon name="alert" size={13} /> {approval.tool} · {approval.risk}
                  </div>
                  <div className="approval-args">{approval.argsRedacted}</div>
                  <div className="approval-actions">
                    <button type="button" className="button primary small" onClick={() => decide(approval, "approve")}>
                      <Icon name="check" size={13} /> Izinkan
                    </button>
                    <button type="button" className="button small" onClick={() => decide(approval, "deny")}>
                      <Icon name="close" size={13} /> Tolak
                    </button>
                  </div>
                </div>
              ))}
            </RailCard>
          )}
        </aside>
      )}

      {settingsOpen && (
        <div className="dialog-backdrop" role="presentation" onClick={() => setSettingsOpen(false)}>
          <section
            className="settings-dialog"
            role="dialog"
            aria-modal="true"
            aria-label="Pengaturan"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="dialog-header">
              <div className="dialog-title">
                <Icon name="settings" size={17} />
                <h2>Pengaturan</h2>
              </div>
              <button
                type="button"
                className="icon-button ghost"
                aria-label="Tutup pengaturan"
                onClick={() => setSettingsOpen(false)}
              >
                <Icon name="close" size={16} />
              </button>
            </div>

            <div className="settings-form">
              <label className="field">
                <span className="field-label"><Icon name="link" size={14} /> Base URL</span>
                <input
                  value={draft.baseUrl}
                  onChange={(event) => setDraft({ ...draft, baseUrl: event.target.value })}
                  placeholder="https://api.openai.com"
                  spellCheck={false}
                  autoComplete="off"
                />
              </label>

              <label className="field">
                <span className="field-label"><Icon name="key" size={14} /> API key</span>
                <span className="field-input-wrap">
                  <input
                    type={showKey ? "text" : "password"}
                    value={draft.apiKey}
                    onChange={(event) => setDraft({ ...draft, apiKey: event.target.value })}
                    placeholder={snapshot?.settings.apiKeySource === "literal" ? "••••••••" : "env:OPENAI_API_KEY"}
                    spellCheck={false}
                    autoComplete="off"
                  />
                  <button
                    type="button"
                    className="icon-button ghost"
                    title={showKey ? "Sembunyikan" : "Tampilkan"}
                    aria-label={showKey ? "Sembunyikan API key" : "Tampilkan API key"}
                    onClick={() => setShowKey(!showKey)}
                  >
                    <Icon name={showKey ? "eyeOff" : "eye"} size={15} />
                  </button>
                </span>
              </label>

              <div className="field">
                <span className="field-label"><Icon name="model" size={14} /> Model</span>
                <span className="field-input-wrap">
                  <select
                    value={draft.model}
                    onChange={(event) => setDraft({ ...draft, model: event.target.value })}
                  >
                    <option value="">Otomatis (discovery)</option>
                    {models.map((id) => (
                      <option key={id} value={id}>{id}</option>
                    ))}
                    {draft.model && !models.includes(draft.model) && (
                      <option value={draft.model}>{draft.model} (tersimpan)</option>
                    )}
                  </select>
                  <button
                    type="button"
                    className="icon-button ghost"
                    title="Uji koneksi dan muat ulang daftar model"
                    aria-label="Uji koneksi dan muat ulang daftar model"
                    onClick={() => void loadModels()}
                    disabled={modelsState === "loading"}
                  >
                    <Icon name="core" size={15} />
                  </button>
                </span>
                {modelsState === "error" && (
                  <span className="form-status err">Gagal memuat model.</span>
                )}
              </div>

              <div className="field">
                <span className="field-label"><Icon name="monitor" size={14} /> Tema</span>
                <div className="segmented">
                  {THEME_ICONS.map((option) => (
                    <button
                      key={option.value}
                      type="button"
                      className={theme === option.value ? "is-active" : ""}
                      title={option.label}
                      aria-label={`Tema ${option.label}`}
                      onClick={() => setTheme(option.value)}
                    >
                      <Icon name={option.icon} size={15} />
                    </button>
                  ))}
                </div>
              </div>

              {saveState === "saved" && (
                <p className="form-status ok"><Icon name="check" size={13} /> Tersimpan.</p>
              )}
              {saveState === "error" && (
                <p className="form-status err"><Icon name="alert" size={13} /> {saveError}</p>
              )}
            </div>

            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => setSettingsOpen(false)}>Batal</button>
              <button type="button" className="button primary" onClick={() => void saveSettings()} disabled={saveState === "saving"}>
                <Icon name="check" size={14} /> {saveState === "saving" ? "Menyimpan…" : "Simpan"}
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}

/** Drop empty/prompt rows and collapse repeated tool errors in the timeline. */
function tidyMessages(items: { role: string; text: string }[]): { role: string; text: string }[] {
  const out: { role: string; text: string }[] = [];
  for (const item of items) {
    if (item.role === "system") continue;
    const text = (item.text ?? "").trim();
    if (!text) continue;
    const compact = compactToolText(text);
    const last = out[out.length - 1];
    const base = compact.replace(/\(×\d+\)/, "");
    const lastBase = last?.text.replace(/\(×\d+\)/, "") ?? "";
    if (compact.startsWith("Gagal tool") && lastBase === base) {
      const count = Number(last.text.match(/\(×(\d+)\)/)?.[1] ?? 1) + 1;
      last.text = `${base}(×${count})`;
      continue;
    }
    out.push({ role: item.role, text: compact });
  }
  return out;
}

function compactToolText(text: string): string {
  if (text.includes("error=unknown_tool")) {
    // The model repeated tool names in its arguments; map to the known name so
    // consecutive failures collapse into a single row with a count.
    const known = ["playwright", "browser", "chrome_mcp", "http_request", "active_scan"];
    const tool = known.find((name) => text.includes(name)) ?? "unknown_tool";
    return `Gagal tool · ${tool} (×1)`;
  }
  return text.length > 240 ? `${text.slice(0, 240)}…` : text;
}

/** Minimal, dependency-free formatting for the agent's markdown-ish answers. */
function MessageText({ text }: { text: string }) {
  return (
    <>
      {text.split("\n").map((line, index) => {
        const trimmed = line.trim();
        if (!trimmed) return <div className="msg-space" key={index} />;
        if (trimmed.startsWith("## ")) {
          return <h3 className="msg-h" key={index}>{inlineFormat(trimmed.slice(3))}</h3>;
        }
        if (/^[-*]\s+/.test(trimmed)) {
          return <div className="msg-li" key={index}>• {inlineFormat(trimmed.replace(/^[-*]\s+/, ""))}</div>;
        }
        if (/^\d+\.\s+/.test(trimmed)) {
          return <div className="msg-li" key={index}>{inlineFormat(trimmed)}</div>;
        }
        return <p className="msg-p" key={index}>{inlineFormat(trimmed)}</p>;
      })}
    </>
  );
}

function inlineFormat(text: string): React.ReactNode[] {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, index) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return <strong key={index}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return <code key={index}>{part.slice(1, -1)}</code>;
    }
    return part;
  });
}

/** Keep the alert readable; raw provider JSON stays in the copyable detail. */
function summarizeError(text: string): string {
  const first = text.split("\n")[0].trim();
  return first.length > 120 ? `${first.slice(0, 120)}…` : first;
}

function ConnectionPill({ connection }: { connection: string }) {
  const tone =
    connection === "connected" ? "ok" : connection === "error" ? "bad" : "wait";
  const label = tone === "ok" ? "Terhubung" : tone === "bad" ? "Terputus" : "Menghubungkan";
  return (
    <span className={`pill pill-${tone}`} title={label} aria-label={label}>
      <span className="pill-dot" aria-hidden="true" />
    </span>
  );
}

function RailCard({ title, icon, children }: { title: string; icon: IconName; children: React.ReactNode }) {
  return (
    <section className="rail-card">
      <h2 className="rail-title"><Icon name={icon} size={13} /> {title}</h2>
      {children}
    </section>
  );
}

function Row({ icon, label, value }: { icon: IconName; label: string; value: string }) {
  return (
    <div className="rail-row">
      <span className="rail-row-label"><Icon name={icon} size={12} /> {label}</span>
      <span className="mono">{value}</span>
    </div>
  );
}
