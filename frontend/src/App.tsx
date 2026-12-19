import { useCallback, useEffect, useRef, useState } from "react";
import { useAppStore } from "./state/appStore";
import { useUiStore } from "./state/uiStore";
import { Icon } from "./components/Icon";
import {
  budgetStatus,
  evidenceDiffsList,
  evidenceList,
  findingsList,
  modeSet,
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
  sessionProfileGet,
} from "./lib/ipc";
import type {
  ApprovalSummary,
  BudgetStatus,
  EvidenceCapture,
  EvidenceDiff,
  FindingSummary,
  RuntimeEvent,
  SessionProfile,
} from "./lib/types";
import { applyRuntimeEvent, errorMessage, type RuntimeUiState } from "./lib/runtimeEvents";
import { Sidebar } from "./features/sidebar/Sidebar";
import { Timeline } from "./features/timeline/Timeline";
import { Composer } from "./features/composer/Composer";
import { TurnStatus } from "./features/composer/TurnStatus";
import { WorkspaceDrawer, type DrawerTab } from "./features/drawer/WorkspaceDrawer";
import { SettingsDialog, type SettingsTab } from "./features/settings/SettingsDialog";
import { FindingDetailDialog } from "./features/report/FindingDetailDialog";
import "./styles/tokens.css";
import "./styles/global.css";

export default function App() {
  const connection = useAppStore((s) => s.connection);
  const snapshot = useAppStore((s) => s.snapshot);
  const error = useAppStore((s) => s.error);
  const initialize = useAppStore((s) => s.initialize);

  const sidebarOpen = useUiStore((s) => s.sidebarOpen);
  const toggleSidebar = useUiStore((s) => s.toggleSidebar);

  useEffect(() => { void initialize(); }, [initialize]);

  const workspace = snapshot?.settings.workspace ?? ".";
  const firstSession = snapshot?.sessions[0]?.id ?? null;

  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [profile, setProfile] = useState<SessionProfile | null>(null);
  const [evidence, setEvidence] = useState<EvidenceCapture[]>([]);
  const [diffs, setDiffs] = useState<EvidenceDiff[]>([]);
  const [input, setInput] = useState("");
  const [selectedSession, setSelectedSession] = useState<string | null>(null);
  const [pendingNew, setPendingNew] = useState(false);
  const [runtime, setRuntime] = useState<RuntimeUiState>({
    status: { activeSession: null, busy: false },
    events: [],
  });
  const [approvals, setApprovals] = useState<ApprovalSummary[]>([]);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("general");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>("scope");
  const [selectedFinding, setSelectedFinding] = useState<FindingSummary | null>(null);
  const [messages, setMessages] = useState<
    { id: string; kind: string; role: string; text: string; ts: string | null; meta: string | null }[]
  >([]);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [creatingSession, setCreatingSession] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [stream, setStream] = useState<string | null>(null);
  const [retrying, setRetrying] = useState(false);
  const [budget, setBudget] = useState<BudgetStatus | null>(null);
  const [runStartedAt, setRunStartedAt] = useState<number | null>(null);

  const openSettings = useCallback((tab: SettingsTab = "general") => {
    setSettingsTab(tab);
    setSettingsOpen(true);
  }, []);

  const openDrawer = useCallback((tab: DrawerTab = "scope") => {
    setDrawerTab(tab);
    setDrawerOpen(true);
  }, []);

  const turnActiveRef = useRef(false);
  const turnSessionRef = useRef<string | null>(null);
  const activeSessionRef = useRef<string | null>(null);
  const composerInputRef = useRef<HTMLTextAreaElement | null>(null);
  const actionsRef = useRef({
    newSession: async () => {},
    stopTurn: () => {},
    toggleSidebar: () => {},
    toggleDrawer: () => {},
  });
  const autoRetryRef = useRef({ count: 0, last: 0 });
  const lastArtifactPollRef = useRef(0);

  const { status: runStatus, events } = runtime;
  const activeSession = pendingNew
    ? null
    : (selectedSession ?? runStatus.activeSession ?? firstSession);
  activeSessionRef.current = activeSession;
  const activeRecord = snapshot?.sessions.find((s) => s.id === activeSession) ?? null;
  const activeTitle = profile?.programName || activeRecord?.title || "New session";
  const activeModelLabel = snapshot?.settings.defaultModel || activeRecord?.model || "Auto model";
  const isTurnInActiveSession = Boolean(
    runStatus.busy &&
      ((turnSessionRef.current ?? runStatus.activeSession) === activeSession ||
        (!activeSession && turnActiveRef.current)),
  );
  const sessionApprovals = approvals.filter((approval) => approval.sessionId === activeSession);
  const isScopeLocked = profile?.scopeStatus === "locked";
  const runningSessionId = runStatus.busy
    ? (turnSessionRef.current ?? runStatus.activeSession)
    : null;
  const runningRecord = runningSessionId
    ? (snapshot?.sessions.find((session) => session.id === runningSessionId) ?? null)
    : null;
  const runningElsewhereTitle =
    runningSessionId && activeSession && runningSessionId !== activeSession
      ? (runningRecord?.title ?? "another session")
      : null;
  const waitingApproval = runningSessionId
    ? approvals.some((approval) => approval.sessionId === runningSessionId)
    : sessionApprovals.length > 0;


  const refreshWorkspaceArtifacts = useCallback(
    async (sessionId: string) => {
      const [nextProfile, nextEvidence, nextDiffs, nextFindings, nextBudget] = await Promise.all([
        sessionProfileGet(sessionId).catch(() => null),
        evidenceList(sessionId, 50).catch(() => []),
        evidenceDiffsList(sessionId, 30).catch(() => []),
        findingsList(sessionId).catch(() => []),
        budgetStatus(sessionId).catch(() => null),
      ]);
      if (activeSessionRef.current !== sessionId) return;
      if (nextProfile) setProfile(nextProfile);
      setEvidence(nextEvidence);
      setDiffs(nextDiffs);
      setFindings(nextFindings);
      if (nextBudget) setBudget(nextBudget);
    },
    [],
  );

  const refreshSessionWorkspace = useCallback(
    async (sessionId: string) => {
      const [nextProfile, nextEvidence, nextDiffs, nextFindings, nextHistory, nextBudget] =
        await Promise.all([
          sessionProfileGet(sessionId).catch(() => null),
          evidenceList(sessionId, 50).catch(() => []),
          evidenceDiffsList(sessionId, 30).catch(() => []),
          findingsList(sessionId).catch(() => []),
          sessionHistory(sessionId).catch(() => null),
          budgetStatus(sessionId).catch(() => null),
        ]);
      if (activeSessionRef.current !== sessionId) return;
      setProfile(nextProfile);
      setEvidence(nextEvidence);
      setDiffs(nextDiffs);
      setFindings(nextFindings);
      if (nextHistory) setMessages(nextHistory);
      if (nextBudget) setBudget(nextBudget);
      void initialize();
    },
    [initialize],
  );

  // Reset modal finding selection when switching sessions.
  useEffect(() => {
    setSelectedFinding(null);
  }, [activeSession]);

  // Collapse sidebar automatically on narrow viewports.
  useEffect(() => {
    const onResize = () => {
      if (window.innerWidth <= 760 && useUiStore.getState().sidebarOpen) {
        useUiStore.getState().setSidebarOpen(false);
      }
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const handleToggleSidebar = useCallback(() => {
    toggleSidebar();
  }, [toggleSidebar]);

  const handleToggleDrawer = useCallback(() => {
    setDrawerOpen((open) => !open);
  }, []);

  const latestError = events
    .slice()
    .reverse()
    .find((event): event is Extract<RuntimeEvent, { kind: "error" }> => event.kind === "error");

  const handleSelectStarter = useCallback((value: string) => {
    setInput(value);
    requestAnimationFrame(() => composerInputRef.current?.focus());
  }, []);

  const handleEvent = useCallback((event: RuntimeEvent) => {
    if (event.kind === "started") {
      const wasDraftOrSame =
        activeSessionRef.current === null || activeSessionRef.current === event.sessionId;
      turnActiveRef.current = true;
      turnSessionRef.current = event.sessionId;
      if (wasDraftOrSame) {
        activeSessionRef.current = event.sessionId;
        setSelectedSession(event.sessionId);
        setPendingNew(false);
        setStream("");
        void sessionHistory(event.sessionId)
          .then((items) => {
            if (activeSessionRef.current === event.sessionId && items.length > 0) {
              setMessages(items);
            }
          })
          .catch(() => {});
        void sessionProfileGet(event.sessionId)
          .then((p) => {
            if (activeSessionRef.current === event.sessionId) setProfile(p);
          })
          .catch(() => {});
      }
      void initialize();
    }
    if (event.kind === "status") {
      const statusSession = turnSessionRef.current ?? activeSessionRef.current;
      if (statusSession && statusSession === activeSessionRef.current) {
        void refreshWorkspaceArtifacts(statusSession);
      }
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
    if (event.kind === "error") {
      const erroredSession = event.sessionId ?? activeSessionRef.current;
      if (erroredSession && activeSessionRef.current === erroredSession) {
        void sessionHistory(erroredSession)
          .then((items) => {
            if (activeSessionRef.current === erroredSession) setMessages(items);
          })
          .catch(() => {});
      }
      void initialize();
    }
    if (event.kind === "finished") {
      const finishedSession = event.sessionId;
      const viewingFinished =
        !finishedSession ||
        activeSessionRef.current === null ||
        activeSessionRef.current === finishedSession;
      if (finishedSession) {
        if (viewingFinished) {
          activeSessionRef.current = finishedSession;
          setSelectedSession(finishedSession);
          setPendingNew(false);
          void refreshSessionWorkspace(finishedSession).catch(() => {
            if (event.text.trim() && activeSessionRef.current === finishedSession) {
              setMessages((current) => [
                ...current,
                {
                  id: `live-${Date.now()}`,
                  kind: "assistant",
                  role: "assistant",
                  text: event.text,
                  ts: null,
                  meta: null,
                },
              ]);
            }
          });
        }
      } else if (event.text.trim()) {
        setMessages((current) => [
          ...current,
          {
            id: `live-${Date.now()}`,
            kind: "assistant",
            role: "assistant",
            text: event.text,
            ts: null,
            meta: null,
          },
        ]);
      }
      void pendingApprovals().then(setApprovals).catch(() => {});
      void initialize();
    }
    setRuntime((current) => applyRuntimeEvent(current, event));
  }, [initialize, refreshSessionWorkspace, refreshWorkspaceArtifacts]);

  const reportError = useCallback(
    (err: unknown, options: { sessionId?: string | null; preserveStatus?: boolean } = {}) => {
      const event: RuntimeEvent = {
        kind: "error",
        text: errorMessage(err),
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

  const changeApprovalMode = useCallback(
    async (next: "ask" | "full_auto") => {
      try {
        await modeSet(next);
        await initialize();
      } catch (err) {
        reportError(err, { preserveStatus: true });
        throw err;
      }
    },
    [initialize, reportError],
  );

  // Single lightweight poll for runtime status and approvals.
  useEffect(() => {
    const poll = () => {
      if (document.hidden) return;
      if (connection === "error") {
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
                status: {
                  ...current.status,
                  activeSession: status.activeSession ?? current.status.activeSession,
                },
              };
            }
            return { ...current, status };
          }),
        )
        .catch((err: unknown) => reportError(err, { preserveStatus: true }));
      pendingApprovals()
        .then(setApprovals)
        .catch((err: unknown) => reportError(err, { preserveStatus: true }));
      if (activeSession && runStatus.busy && Date.now() - lastArtifactPollRef.current >= 2000) {
        lastArtifactPollRef.current = Date.now();
        void refreshWorkspaceArtifacts(activeSession);
      }
    };
    poll();
    const timer = window.setInterval(poll, 1500);
    const onVisibility = () => {
      if (!document.hidden) poll();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [activeSession, connection, initialize, refreshWorkspaceArtifacts, reportError, runStatus.busy]);

  // Load full per-session workspace state whenever activeSession changes.
  useEffect(() => {
    let active = true;
    if (!activeSession) {
      setMessages([]);
      setFindings([]);
      setProfile(null);
      setEvidence([]);
      setDiffs([]);
      setBudget(null);
      return;
    }
    if (turnSessionRef.current !== activeSession) {
      setStream(null);
    }
    setBudget(null);
    void Promise.all([
      sessionHistory(activeSession).catch(() => []),
      sessionProfileGet(activeSession).catch(() => null),
      evidenceList(activeSession, 50).catch(() => []),
      evidenceDiffsList(activeSession, 30).catch(() => []),
      findingsList(activeSession).catch(() => []),
      budgetStatus(activeSession).catch(() => null),
    ]).then(([hist, prof, caps, diffRows, fnds, bud]) => {
      if (!active) return;
      setMessages(hist);
      setProfile(prof);
      setEvidence(caps);
      setDiffs(diffRows);
      setFindings(fnds);
      if (bud) setBudget(bud);
    });
    return () => {
      active = false;
    };
  }, [activeSession]);

  // Start the banner timer as soon as a turn becomes busy; reset it when idle.
  useEffect(() => {
    if (!runStatus.busy) {
      setRunStartedAt(null);
      return;
    }
    setRunStartedAt((current) => current ?? Date.now());
  }, [runStatus.busy]);

  const ensureSession = useCallback(async (): Promise<string> => {
    if (activeSessionRef.current) return activeSessionRef.current;
    const id = await sessionCreate();
    activeSessionRef.current = id;
    setSelectedSession(id);
    setPendingNew(false);
    await initialize();
    return id;
  }, [initialize]);

  const newSession = async () => {
    if (creatingSession) return;
    setCreatingSession(true);
    try {
      setInput("");
      setPendingNew(true);
      setSelectedSession(null);
      setMessages([]);
      setFindings([]);
      setProfile(null);
      setEvidence([]);
      setDiffs([]);
      setStream(null);
      setDrawerOpen(false);
      requestAnimationFrame(() => composerInputRef.current?.focus());
    } finally {
      setCreatingSession(false);
    }
  };

  const stopTurn = () => {
    const session = turnSessionRef.current ?? activeSession;
    if (session) {
      setStopping(true);
      runtimeStop(session).catch((err: unknown) => reportError(err, { sessionId: session }));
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
    setStream("");
    setMessages((current) => [
      ...current,
      {
        id: `pending-user-${Date.now()}`,
        kind: "user",
        role: "user",
        text,
        ts: new Date().toISOString(),
        meta: null,
      },
    ]);
    setRuntime((current) => ({ ...current, status: { ...current.status, busy: true } }));
    setPendingNew(false);
    const request = activeSession
      ? runtimeChatSend(activeSession, text, workspace, handleEvent)
      : runtimeChat(text, handleEvent);
    if (activeSession) {
      void initialize();
    }
    request.catch((err: unknown) => reportError(err, { sessionId: activeSession }));
  };

  const steer = () => {
    const session = turnSessionRef.current ?? activeSession;
    const text = input.trim();
    if (!session || !text) return;
    runtimeSteer(session, text).catch((err: unknown) => reportError(err, { sessionId: session }));
    setInput("");
  };

  const deleteSession = async (id: string) => {
    if (pendingDelete !== id) {
      setPendingDelete(id);
      window.setTimeout(() => {
        setPendingDelete((current) => (current === id ? null : current));
      }, 4000);
      return;
    }
    setPendingDelete(null);
    try {
      const remaining = (snapshot?.sessions ?? []).filter((session) => session.id !== id);
      await sessionDelete(id);
      if (activeSession === id) {
        const nextId = remaining[0]?.id ?? null;
        setSelectedSession(nextId);
        setPendingNew(nextId === null);
        setMessages([]);
        setStream(null);
      }
      await initialize();
    } catch (err) {
      reportError(err);
    }
  };

  const decide = (approval: ApprovalSummary, decision: "approve" | "deny") => {
    turnActiveRef.current = true;
    turnSessionRef.current = approval.sessionId;
    setSelectedSession(approval.sessionId);
    setPendingNew(false);
    setStopping(false);
    setApprovals((current) => current.filter((item) => item.id !== approval.id));
    setRuntime((current) => ({
      ...current,
      status: { activeSession: approval.sessionId, busy: true },
    }));
    runtimeDecide(approval.sessionId, decision, handleEvent, approval.id).catch((err: unknown) =>
      reportError(err, { sessionId: approval.sessionId }),
    );
  };

  const dismissError = () => {
    setRuntime((current) => {
      const index = current.events.map((event) => event.kind).lastIndexOf("error");
      return index < 0 ? current : { ...current, events: current.events.filter((_, i) => i !== index) };
    });
  };

  actionsRef.current = {
    newSession,
    stopTurn,
    toggleSidebar: handleToggleSidebar,
    toggleDrawer: handleToggleDrawer,
  };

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
        openSettings("shortcuts");
      }
      if (mod && event.key === ",") {
        event.preventDefault();
        openSettings("general");
      }
      if (mod && key === "b") {
        event.preventDefault();
        actionsRef.current.toggleSidebar();
      }
      if (mod && key === "j") {
        event.preventDefault();
        actionsRef.current.toggleDrawer();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [openSettings]);

  const drawerBadgeCount = findings.length + evidence.length;

  return (
    <div className={`app-shell${sidebarOpen ? "" : " sidebar-closed"}`}>
      {sidebarOpen && (
        <div
          className="drawer-backdrop has-sidebar"
          aria-hidden="true"
          onClick={() => {
            if (window.innerWidth <= 760 && sidebarOpen) toggleSidebar();
          }}
        />
      )}
      {sidebarOpen && (
        <Sidebar
          sessions={snapshot?.sessions ?? []}
          activeSession={activeSession}
          runningSessionId={runningSessionId}
          approvals={approvals}
          pendingDelete={pendingDelete}
          creatingSession={creatingSession}
          onSelect={(id) => {
            setPendingNew(false);
            setSelectedSession(id);
            if (window.innerWidth <= 760 && sidebarOpen) handleToggleSidebar();
          }}
          onNew={() => void newSession()}
          onDelete={(id) => void deleteSession(id)}
          onCancelDelete={() => setPendingDelete(null)}
          onSettings={() => openSettings("general")}
        />
      )}

      <main className="workspace">
        <header className="app-titlebar">
          <div className="tb-left">
            <button
              type="button"
              className="icon-button ghost tb-btn"
              title={sidebarOpen ? "Hide sidebar (Ctrl+B)" : "Show sidebar (Ctrl+B)"}
              aria-label={sidebarOpen ? "Hide sidebar" : "Show sidebar"}
              onClick={handleToggleSidebar}
            >
              <Icon name="sessions" size={15} />
            </button>
            <span className="tb-title" title={activeTitle}>
              {activeTitle}
            </span>
          </div>
          <div className="tb-right">
            {connection !== "connected" && <ConnectionStatus connection={connection} />}
            {!sidebarOpen && (
              <>
                <button
                  type="button"
                  className="icon-button ghost tb-btn"
                  title="New session (Ctrl+N)"
                  aria-label="New session"
                  onClick={() => void newSession()}
                  disabled={creatingSession}
                >
                  <Icon name="plus" size={15} />
                </button>
                <button
                  type="button"
                  className="icon-button ghost tb-btn"
                  title="Open settings (Ctrl+,)"
                  aria-label="Open settings"
                  onClick={() => openSettings("general")}
                >
                  <Icon name="settings" size={15} />
                </button>
              </>
            )}
            <button
              type="button"
              className={`tb-workspace-btn${drawerOpen ? " is-active" : ""}${
                isScopeLocked ? " is-locked" : ""
              }`}
              title={
                isScopeLocked
                  ? "Workspace: Scope & ROE locked — Evidence & Report (Ctrl+J)"
                  : "Workspace: Scope & ROE unlocked — Evidence & Report (Ctrl+J)"
              }
              aria-label="Open Workspace panel"
              aria-expanded={drawerOpen}
              onClick={() => setDrawerOpen((value) => !value)}
            >
              <Icon name={isScopeLocked ? "lock" : "layers"} size={13} />
              <span>Workspace</span>
              {drawerBadgeCount > 0 && (
                <span className="tb-workspace-count tabular">{drawerBadgeCount}</span>
              )}
            </button>
          </div>
        </header>

        {connection === "error" ? (
          <div className="timeline">
            <div className="timeline-inner">
              <div className="empty-state error-state">
                <Icon name="alert" size={32} />
                <h1>Core connection failed</h1>
                <p>{error}</p>
                <button
                  type="button"
                  className="button primary"
                  onClick={() => void retryConnection()}
                  disabled={retrying}
                >
                  <Icon name="refresh" size={14} />
                  <span>{retrying ? "Retrying…" : "Retry connection"}</span>
                </button>
              </div>
            </div>
          </div>
        ) : (
          <Timeline
            messages={messages}
            stream={isTurnInActiveSession ? stream : null}
            busy={isTurnInActiveSession}
            stopping={stopping}
            approvals={sessionApprovals}
            decide={decide}
            onSelectStarter={handleSelectStarter}
          />
        )}

        <div className="dock">
          <div className="dock-inner">
            {snapshot?.startupWarnings.map((warning, index) => (
              <div className="dock-notice tone-warn" role="alert" key={`startup-${index}`}>
                <Icon name="alert" size={13} />
                <span title={warning}>{warning}</span>
              </div>
            ))}

            {latestError && (
              <div className="dock-notice tone-err" role="alert">
                <Icon name="alert" size={13} />
                <span title={latestError.text}>{summarizeError(latestError.text)}</span>
                <div className="dock-notice-actions">
                  <button
                    type="button"
                    className="icon-button ghost"
                    title="Copy error details"
                    aria-label="Copy error details"
                    onClick={() => void navigator.clipboard.writeText(latestError.text)}
                  >
                    <Icon name="copy" size={13} />
                  </button>
                  <button
                    type="button"
                    className="icon-button ghost"
                    title="Dismiss error"
                    aria-label="Dismiss error"
                    onClick={dismissError}
                  >
                    <Icon name="close" size={13} />
                  </button>
                </div>
              </div>
            )}

            <TurnStatus
              busy={runStatus.busy}
              stopping={stopping}
              streaming={Boolean(stream) && isTurnInActiveSession}
              waitingApproval={waitingApproval}
              elsewhereLabel={runningElsewhereTitle}
              startedAt={runStartedAt}
            />

            <Composer
              busy={runStatus.busy}
              stopping={stopping}
              input={input}
              setInput={setInput}
              inputRef={composerInputRef}
              onSubmit={submit}
              onSteer={steer}
              onStop={stopTurn}
              mode={snapshot?.settings.mode ?? "ask"}
              onModeChange={changeApprovalMode}
              modelLabel={activeModelLabel}
              onOpenModel={() => openSettings("provider")}
              budget={budget}
            />
          </div>
        </div>
      </main>

      <WorkspaceDrawer
        open={drawerOpen}
        tab={drawerTab}
        onTabChange={setDrawerTab}
        onClose={() => setDrawerOpen(false)}
        sessionId={activeSession}
        profile={profile}
        evidence={evidence}
        diffs={diffs}
        findings={findings}
        onEnsureSession={ensureSession}
        onRefreshSession={refreshSessionWorkspace}
        onSelectFinding={(finding) => setSelectedFinding(finding)}
      />

      {selectedFinding && (
        <FindingDetailDialog
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
          onOpenReport={() => {
            setSelectedFinding(null);
            openDrawer("report");
          }}
        />
      )}

      {settingsOpen && snapshot && (
        <SettingsDialog
          settings={snapshot.settings}
          initialTab={settingsTab}
          onClose={() => setSettingsOpen(false)}
        />
      )}
    </div>
  );
}

function summarizeError(text: string): string {
  const first = text.split("\n")[0].trim();
  return first.length > 220 ? `${first.slice(0, 220)}…` : first;
}

function ConnectionStatus({ connection }: { connection: string }) {
  const tone = connection === "connected" ? "ok" : connection === "error" ? "bad" : "wait";
  const label = tone === "ok" ? "Connected" : tone === "bad" ? "Disconnected" : "Connecting";
  return (
    <span className={`connection-status connection-${tone}`} title={label} aria-label={label}>
      <span className="connection-dot" aria-hidden="true" />
      <span className="connection-text">{label}</span>
    </span>
  );
}
