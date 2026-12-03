import { useCallback, useEffect, useRef, useState } from "react";
import { applyTheme, useAppStore } from "./state/appStore";
import { useUiStore } from "./state/uiStore";
import { Icon } from "./components/Icon";
import {
  budgetStatus,
  engagementStart,
  findingsList,
  modeSet,
  modelSet,
  modelsList,
  pendingApprovals,
  runtimeChat,
  runtimeChatSend,
  runtimeDecide,
  runtimeStatus,
  runtimeSteer,
  runtimeStop,
  sessionCreate,
  sessionDelete,
  sessionHistory,
} from "./lib/ipc";
import type {
  ApprovalSummary,
  BudgetStatus,
  FindingSummary,
  RuntimeEvent,
} from "./lib/types";
import { applyRuntimeEvent, errorMessage, type RuntimeUiState } from "./lib/runtimeEvents";
import { Sidebar } from "./features/sidebar/Sidebar";
import { Timeline } from "./features/timeline/Timeline";
import { Composer } from "./features/composer/Composer";
import { Rail } from "./features/rail/Rail";
import { SettingsDialog } from "./features/settings/SettingsDialog";
import { ReportViewer } from "./features/report/ReportViewer";
import { ShortcutsOverlay } from "./features/shortcuts/ShortcutsOverlay";
import "./styles/tokens.css";
import "./styles/global.css";

export default function App() {
  const connection = useAppStore((s) => s.connection);
  const snapshot = useAppStore((s) => s.snapshot);
  const error = useAppStore((s) => s.error);
  const theme = useAppStore((s) => s.theme);
  const initialize = useAppStore((s) => s.initialize);
  const setTheme = useAppStore((s) => s.setTheme);

  const railOpen = useUiStore((s) => s.railOpen);
  const sidebarOpen = useUiStore((s) => s.sidebarOpen);
  const shortcutsOpen = useUiStore((s) => s.shortcutsOpen);
  const viewMode = useUiStore((s) => s.viewMode);
  const toggleRail = useUiStore((s) => s.toggleRail);
  const toggleSidebar = useUiStore((s) => s.toggleSidebar);
  const setShortcutsOpen = useUiStore((s) => s.setShortcutsOpen);
  const toggleViewMode = useUiStore((s) => s.toggleViewMode);

  useEffect(() => { void initialize(); }, [initialize]);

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
  const [pendingNew, setPendingNew] = useState(false);
  const [runtime, setRuntime] = useState<RuntimeUiState>({
    status: { activeSession: null, busy: false },
    events: [],
  });
  const [approvals, setApprovals] = useState<ApprovalSummary[]>([]);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [reportSession, setReportSession] = useState<string | null>(null);
  const [messages, setMessages] = useState<{ id: string; kind: string; role: string; text: string; ts: string | null; meta: string | null }[]>([]);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [creatingSession, setCreatingSession] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [stream, setStream] = useState<string | null>(null);
  const [budget, setBudget] = useState<BudgetStatus | null>(null);
  const [models, setModels] = useState<string[]>([]);
  const [retrying, setRetrying] = useState(false);

  const turnActiveRef = useRef(false);
  const turnSessionRef = useRef<string | null>(null);
  const actionsRef = useRef({ newSession: async () => {}, stopTurn: () => {} });
  const autoRetryRef = useRef({ count: 0, last: 0 });

  const { status: runStatus, events } = runtime;
  const activeSession = pendingNew
    ? null
    : (selectedSession ?? runStatus.activeSession ?? firstSession);
  const activeTitle = snapshot?.sessions.find((s) => s.id === activeSession)?.title ?? "New session";
  const sessionApprovals = approvals.filter((approval) => approval.sessionId === activeSession);
  const latestError = events
    .slice()
    .reverse()
    .find((event): event is Extract<RuntimeEvent, { kind: "error" }> => event.kind === "error");

  const handleEvent = useCallback((event: RuntimeEvent) => {
    if (event.kind === "started") {
      turnActiveRef.current = true;
      turnSessionRef.current = event.sessionId;
      setSelectedSession(event.sessionId);
      setPendingNew(false);
      setMessages([]);
      setStream("");
    }
    if (event.kind === "delta") {
      const owner = turnSessionRef.current ?? event.sessionId;
      if (event.sessionId === owner) {
        setStream((current) => (current ?? "") + event.text);
      }
    }
    if (event.kind === "finished" || event.kind === "error") {
      turnActiveRef.current = false;
      turnSessionRef.current = null;
      setStopping(false);
      setStream(null);
    }
    if (event.kind === "finished" && event.text.trim()) {
      setMessages((current) => [...current, {
        id: `live-${Date.now()}`,
        kind: "assistant",
        role: "assistant",
        text: event.text,
        ts: null,
        meta: null,
      }]);
    }
    setRuntime((current) => applyRuntimeEvent(current, event));
  }, []);

  const reportError = useCallback(
    (error: unknown, options: { sessionId?: string | null; preserveStatus?: boolean } = {}) => {
      const event: RuntimeEvent = {
        kind: "error",
        text: errorMessage(error),
        ...(options.sessionId ? { sessionId: options.sessionId } : {}),
      };
      if (!options.preserveStatus) {
        turnActiveRef.current = false;
        turnSessionRef.current = null;
        setStopping(false);
        setStream(null);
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

  // One poll owns status, approvals and budget. A stale poll must never flip
  // the composer back to "send" while an optimistic turn is in flight.
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (connection === "error") {
        // The core handshake failed; try to recover automatically instead of
        // leaving the user on a dead screen — but back off and cap the retries
        // so a dead core doesn't hammer appReady() over IPC forever. A manual
        // Retry button in the error state resets the counter.
        const now = Date.now();
        const elapsed = now - autoRetryRef.current.last;
        const gapMs = Math.min(2000 * 2 ** autoRetryRef.current.count, 30_000);
        if (elapsed >= gapMs && autoRetryRef.current.count < 12) {
          autoRetryRef.current.count += 1;
          autoRetryRef.current.last = now;
          void initialize();
        }
      }
      runtimeStatus()
        .then((status) =>
          setRuntime((current) => {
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
      if (activeSession) {
        budgetStatus(activeSession)
          .then(setBudget)
          .catch((error: unknown) => reportError(error, { preserveStatus: true }));
      } else {
        setBudget(null);
      }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [activeSession, connection, initialize, reportError]);

  useEffect(() => {
    let active = true;
    if (!activeSession) {
      setMessages([]);
      return;
    }
    setStream(null);
    sessionHistory(activeSession)
      .then((items) => {
        if (active) setMessages(items);
      })
      .catch(() => { if (active) setMessages([]); });
    return () => { active = false; };
  }, [activeSession]);

  useEffect(() => {
    let active = true;
    if (!activeSession) {
      setFindings([]);
      return;
    }
    findingsList(activeSession)
      .then((items) => { if (active) setFindings(items); })
      .catch((error: unknown) => {
        if (active) {
          setFindings([]);
          reportError(error, { preserveStatus: true });
        }
      });
    return () => { active = false; };
  }, [activeSession, reportError]);

  useEffect(() => {
    modelsList().then(setModels).catch(() => setModels([]));
  }, []);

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
      setStream(null);
    } catch (error) {
      reportError(error);
      setPendingNew(true);
      setSelectedSession(null);
    } finally {
      setCreatingSession(false);
    }
  };

  const stopTurn = () => {
    const session = turnSessionRef.current ?? activeSession;
    if (session) {
      setStopping(true);
      runtimeStop(session).catch((error: unknown) => reportError(error, { sessionId: session }));
    } else {
      turnActiveRef.current = false;
      turnSessionRef.current = null;
      setRuntime((current) => ({ ...current, status: { ...current.status, busy: false } }));
    }
  };

  const retryConnection = async () => {
    if (retrying) return;
    setRetrying(true);
    autoRetryRef.current.count = 0;
    autoRetryRef.current.last = 0;
    try {
      await initialize();
    } finally {
      setRetrying(false);
    }
  };

  const submit = () => {
    if (runStatus.busy) {
      stopTurn();
      return;
    }
    const text = input.trim();
    if (!text) return;
    setInput("");
    turnActiveRef.current = true;
    turnSessionRef.current = activeSession;
    setStopping(false);
    setRuntime((current) => ({ ...current, status: { ...current.status, busy: true } }));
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
    setRuntime((current) => ({ ...current, status: { ...current.status, busy: true } }));
    setPendingNew(false);
    engagementStart(url, workspace, handleEvent).catch((error: unknown) => reportError(error));
  };

  const steer = () => {
    const session = turnSessionRef.current ?? activeSession;
    const text = input.trim();
    if (!session || !text) return;
    runtimeSteer(session, text).catch((error: unknown) => reportError(error, { sessionId: session }));
    setInput("");
  };

  const deleteSession = async (id: string) => {
    if (pendingDelete !== id) {
      setPendingDelete(id);
      // Arm expires after a few seconds; the user must confirm while armed.
      window.setTimeout(() => {
        setPendingDelete((current) => (current === id ? null : current));
      }, 4000);
      return;
    }
    setPendingDelete(null);
    try {
      await sessionDelete(id);
      if (activeSession === id) {
        setSelectedSession(null);
        setPendingNew(true);
        setMessages([]);
        setStream(null);
      }
      await initialize();
    } catch (error) {
      reportError(error);
    }
  };

  const decide = (approval: ApprovalSummary, decision: "approve" | "deny") => {
    turnActiveRef.current = true;
    turnSessionRef.current = approval.sessionId;
    // A decision resumes that session: make it the visible one so its reply
    // cannot land in another session's timeline.
    setSelectedSession(approval.sessionId);
    setPendingNew(false);
    setStopping(false);
    setApprovals((current) => current.filter((item) => item.id !== approval.id));
    setRuntime((current) => ({
      ...current,
      status: { activeSession: approval.sessionId, busy: true },
    }));
    runtimeDecide(approval.sessionId, decision, handleEvent, approval.id)
      .catch((error: unknown) => reportError(error, { sessionId: approval.sessionId }));
  };

  const changeMode = (mode: string) => {
    void modeSet(mode)
      .then(() => initialize())
      .catch((error: unknown) => reportError(error, { preserveStatus: true }));
  };

  const changeModel = (model: string) => {
    void modelSet(model)
      .then(() => initialize())
      .catch((error: unknown) => reportError(error, { preserveStatus: true }));
  };

  const dismissError = () => {
    setRuntime((current) => {
      const index = current.events.map((event) => event.kind).lastIndexOf("error");
      return index < 0 ? current : { ...current, events: current.events.filter((_, i) => i !== index) };
    });
  };

  actionsRef.current = { newSession, stopTurn };

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const mod = event.ctrlKey || event.metaKey;
      const key = event.key.toLowerCase();
      if (mod && key === "n") {
        event.preventDefault();
        void actionsRef.current.newSession();
      }
      if (mod && event.key === "/") {
        event.preventDefault();
        setShortcutsOpen(true);
      }
      if (mod && key === "b") {
        event.preventDefault();
        toggleSidebar();
      }
      if (mod && event.shiftKey && key === "m") {
        event.preventDefault();
        document.querySelector<HTMLSelectElement>(".control-select select")?.focus();
      }
      if (mod && key === "j") {
        event.preventDefault();
        toggleRail();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [setShortcutsOpen, toggleSidebar, toggleRail]);

  return (
    <div className={`app-shell${railOpen ? " rail-open" : " rail-closed"}${sidebarOpen ? "" : " sidebar-closed"}`}>
      {sidebarOpen && (
        <Sidebar
          sessions={snapshot?.sessions ?? []}
          activeSession={activeSession}
          approvals={approvals}
          pendingDelete={pendingDelete}
          creatingSession={creatingSession}
          open={sidebarOpen}
          onSelect={(id) => { setPendingNew(false); setSelectedSession(id); }}
          onNew={() => void newSession()}
          onDelete={(id) => void deleteSession(id)}
          onSettings={() => setSettingsOpen(true)}
          onShortcuts={() => setShortcutsOpen(true)}
          onToggleSidebar={toggleSidebar}
        />
      )}

      <main className="workspace">
        <header className="session-header">
          <button
            type="button"
            className="icon-button ghost"
            title="Toggle sidebar (Ctrl+B)"
            aria-label="Toggle sidebar"
            onClick={toggleSidebar}
          >
            <Icon name="sessions" size={16} />
          </button>
          <span className="session-header-title" title={activeTitle}>{activeTitle}</span>
          <span className="header-spacer" />
          {runStatus.busy && activeSession && (
            <span className="chip chip-running" title={`Running in session ${activeSession.slice(0, 8)}`}>
              <Icon name="core" size={12} /> {runStatus.activeSession && runStatus.activeSession !== activeSession ? "Turn running elsewhere" : "Running"}
            </span>
          )}
          {!railOpen && (
            <button
              type="button"
              className="icon-button ghost"
              title="Show session rail (Ctrl+J)"
              aria-label="Show session rail"
              onClick={toggleRail}
            >
              <Icon name="core" size={16} />
            </button>
          )}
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
              title="Copy error details"
              aria-label="Copy error details"
              onClick={() => void navigator.clipboard.writeText(latestError.text)}
            >
              <Icon name="link" size={14} />
            </button>
            <button type="button" className="icon-button ghost" aria-label="Dismiss error" onClick={dismissError}>
              <Icon name="close" size={14} />
            </button>
          </div>
        )}

        {connection === "error" ? (
          <div className="timeline">
            <div className="empty-state error-state">
              <Icon name="alert" size={32} />
              <h1>Core connection failed</h1>
              <p>{error}</p>
              <button type="button" className="button primary" onClick={() => void retryConnection()} disabled={retrying}>
                <Icon name="core" size={14} /> {retrying ? "Retrying…" : "Retry connection"}
              </button>
            </div>
          </div>
        ) : (
          <Timeline
            messages={messages}
            stream={stream}
            busy={runStatus.busy}
            stopping={stopping}
            viewMode={viewMode}
            approvals={sessionApprovals}
            decide={decide}
            onToggleViewMode={toggleViewMode}
            onStartEngagement={startEngagement}
          />
        )}

        <Composer
          mode={snapshot?.settings.mode ?? "full_auto"}
          models={models}
          model={snapshot?.settings.defaultModel ?? null}
          budget={budget}
          busy={runStatus.busy}
          stopping={stopping}
          input={input}
          setInput={setInput}
          onModeChange={changeMode}
          onModelChange={changeModel}
          onSubmit={submit}
          onStartEngagement={startEngagement}
          onSteer={steer}
          onStop={stopTurn}
          onOpenSettings={() => setSettingsOpen(true)}
        />
      </main>

      <Rail
        open={railOpen}
        findings={findings}
        approvals={approvals}
        decide={decide}
        onToggle={toggleRail}
        onOpenReport={() => activeSession && setReportSession(activeSession)}
        hasReport={findings.length > 0}
      />

      {reportSession && (
        <ReportViewer sessionId={reportSession} onClose={() => setReportSession(null)} />
      )}
      {settingsOpen && snapshot && (
        <SettingsDialog
          settings={snapshot.settings}
          theme={theme}
          setTheme={setTheme}
          onClose={() => setSettingsOpen(false)}
        />
      )}
      {shortcutsOpen && <ShortcutsOverlay onClose={() => setShortcutsOpen(false)} />}
    </div>
  );
}

function summarizeError(text: string): string {
  const first = text.split("\n")[0].trim();
  return first.length > 120 ? `${first.slice(0, 120)}…` : first;
}

function ConnectionPill({ connection }: { connection: string }) {
  const tone = connection === "connected" ? "ok" : connection === "error" ? "bad" : "wait";
  const label = tone === "ok" ? "Connected" : tone === "bad" ? "Disconnected" : "Connecting";
  return (
    <span className={`pill pill-${tone}`} title={label} aria-label={label}>
      <span className="pill-dot" aria-hidden="true" />
    </span>
  );
}
