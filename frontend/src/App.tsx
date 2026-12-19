import { useCallback, useEffect, useRef, useState } from "react";
import { applyTheme, useAppStore } from "./state/appStore";
import { useUiStore } from "./state/uiStore";
import { Icon } from "./components/Icon";
import {
  budgetStatus,
  engagementStart,
  modeSet,
  evidenceDiffsList,
  evidenceList,
  findingsList,
  pendingApprovals,
  runtimeChat,
  runtimeChatSend,
  runtimeDecide,
  runtimeStatus,
  runtimeSteer,
  runtimeStop,
  sessionCreate,
  sessionDelete,
  sessionHarnessControl,
  sessionHistory,
  sessionProfileGet,
  sessionScopeLock,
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
import { extractTargetUrl } from "./lib/format";
import { Dialog } from "./components/Dialog";
import { Sidebar } from "./features/sidebar/Sidebar";
import { Timeline } from "./features/timeline/Timeline";
import { Composer } from "./features/composer/Composer";
import { WorkspaceDrawer, type DrawerTab } from "./features/drawer/WorkspaceDrawer";
import { SettingsDialog, type SettingsTab } from "./features/settings/SettingsDialog";
import { FindingDetailDialog } from "./features/report/FindingDetailDialog";
import "./styles/tokens.css";
import "./styles/global.css";

function formatPhaseLabel(phase: string | undefined): string {
  if (!phase) return "Intake";
  return phase.charAt(0).toUpperCase() + phase.slice(1);
}

export default function App() {
  const connection = useAppStore((s) => s.connection);
  const snapshot = useAppStore((s) => s.snapshot);
  const error = useAppStore((s) => s.error);
  const theme = useAppStore((s) => s.theme);
  const initialize = useAppStore((s) => s.initialize);
  const setTheme = useAppStore((s) => s.setTheme);

  const sidebarOpen = useUiStore((s) => s.sidebarOpen);
  const viewMode = useUiStore((s) => s.viewMode);
  const toggleSidebar = useUiStore((s) => s.toggleSidebar);
  const setViewMode = useUiStore((s) => s.setViewMode);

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
  const [lockingScope, setLockingScope] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<FindingSummary | null>(null);
  const [messages, setMessages] = useState<
    { id: string; kind: string; role: string; text: string; ts: string | null; meta: string | null }[]
  >([]);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [creatingSession, setCreatingSession] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [stream, setStream] = useState<string | null>(null);
  const [budget, setBudget] = useState<BudgetStatus | null>(null);
  const [retrying, setRetrying] = useState(false);
  // Engagement runs unattended role sessions and cannot approve tools mid-run,
  // so Ask mode is refused by the core too. Surface that before starting.
  const [pendingEngagement, setPendingEngagement] = useState<string | null>(null);
  const [switchingMode, setSwitchingMode] = useState(false);
  const [modeError, setModeError] = useState<string | null>(null);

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
  const isPaused = profile?.runStatus === "paused";

  const refreshWorkspaceArtifacts = useCallback(
    async (sessionId: string) => {
      const [nextProfile, nextEvidence, nextDiffs, nextFindings] = await Promise.all([
        sessionProfileGet(sessionId).catch(() => null),
        evidenceList(sessionId, 50).catch(() => []),
        evidenceDiffsList(sessionId, 30).catch(() => []),
        findingsList(sessionId).catch(() => []),
      ]);
      if (activeSessionRef.current !== sessionId) return;
      if (nextProfile) setProfile(nextProfile);
      setEvidence(nextEvidence);
      setDiffs(nextDiffs);
      setFindings(nextFindings);
    },
    [],
  );

  const refreshSessionWorkspace = useCallback(
    async (sessionId: string) => {
      const [nextProfile, nextEvidence, nextDiffs, nextFindings, nextBudget, nextHistory] =
        await Promise.all([
          sessionProfileGet(sessionId).catch(() => null),
          evidenceList(sessionId, 50).catch(() => []),
          evidenceDiffsList(sessionId, 30).catch(() => []),
          findingsList(sessionId).catch(() => []),
          budgetStatus(sessionId).catch(() => null),
          sessionHistory(sessionId).catch(() => null),
        ]);
      if (activeSessionRef.current !== sessionId) return;
      setProfile(nextProfile);
      setEvidence(nextEvidence);
      setDiffs(nextDiffs);
      setFindings(nextFindings);
      if (nextBudget) setBudget(nextBudget);
      if (nextHistory) setMessages(nextHistory);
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

  // Single lightweight poll for runtime status, approvals, and budget.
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
      if (activeSession) {
        budgetStatus(activeSession)
          .then(setBudget)
          .catch((err: unknown) => reportError(err, { preserveStatus: true }));
        if (runStatus.busy && Date.now() - lastArtifactPollRef.current >= 2000) {
          lastArtifactPollRef.current = Date.now();
          void refreshWorkspaceArtifacts(activeSession);
        }
      } else {
        setBudget(null);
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
      return;
    }
    if (turnSessionRef.current !== activeSession) {
      setStream(null);
    }
    void Promise.all([
      sessionHistory(activeSession).catch(() => []),
      sessionProfileGet(activeSession).catch(() => null),
      evidenceList(activeSession, 50).catch(() => []),
      evidenceDiffsList(activeSession, 30).catch(() => []),
      findingsList(activeSession).catch(() => []),
    ]).then(([hist, prof, caps, diffRows, fnds]) => {
      if (!active) return;
      setMessages(hist);
      setProfile(prof);
      setEvidence(caps);
      setDiffs(diffRows);
      setFindings(fnds);
    });
    return () => {
      active = false;
    };
  }, [activeSession]);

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
      setBudget(null);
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
      void sessionHarnessControl(session, "stop")
        .then((p) => {
          if (activeSessionRef.current === session) setProfile(p);
        })
        .catch(() => {});
    } else {
      turnActiveRef.current = false;
      turnSessionRef.current = null;
      setRuntime((current) => ({ ...current, status: { ...current.status, busy: false } }));
    }
  };

  const togglePauseResume = async () => {
    if (!activeSession || !profile) return;
    try {
      const action = profile.runStatus === "paused" ? "resume" : "pause";
      const updated = await sessionHarnessControl(activeSession, action);
      setProfile(updated);
      await refreshSessionWorkspace(activeSession);
    } catch (err) {
      reportError(err, { sessionId: activeSession, preserveStatus: true });
    }
  };

  const lockScopeAndStart = async (targetSessionId?: string) => {
    const sessionId = targetSessionId ?? activeSession;
    if (!sessionId || lockingScope) return;
    setLockingScope(true);
    try {
      const lockedProfile = await sessionScopeLock(sessionId, true);
      setProfile(lockedProfile);
      await refreshSessionWorkspace(sessionId);
      if (!runStatus.busy) {
        const kickOff = `Scope & ROE sudah dikunci untuk ${lockedProfile.programName || lockedProfile.inScope.join(", ")}. Mulai fase recon awal dan kumpulkan baseline HTTP capture dalam batas scope.`;
        turnActiveRef.current = true;
        turnSessionRef.current = sessionId;
        setStopping(false);
        setStream("");
        setRuntime((current) => ({
          ...current,
          status: { activeSession: sessionId, busy: true },
        }));
        runtimeChatSend(sessionId, kickOff, workspace, handleEvent).catch((err: unknown) =>
          reportError(err, { sessionId }),
        );
      }
    } catch (err) {
      reportError(err, { sessionId, preserveStatus: true });
    } finally {
      setLockingScope(false);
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

  const launchEngagement = (url: string) => {
    setInput("");
    turnActiveRef.current = true;
    setStopping(false);
    setRuntime((current) => ({ ...current, status: { ...current.status, busy: true } }));
    setPendingNew(false);
    engagementStart(url, workspace, handleEvent).catch((err: unknown) => reportError(err));
  };

  const startBriefIntake = () => {
    const url = extractTargetUrl(input) ?? input.trim();
    if (!url || runStatus.busy) return;
    if (snapshot?.settings.mode !== "full_auto") {
      setModeError(null);
      setPendingEngagement(url);
      return;
    }
    launchEngagement(url);
  };

  const confirmFullAutoEngagement = async () => {
    if (!pendingEngagement || switchingMode) return;
    setSwitchingMode(true);
    setModeError(null);
    try {
      await modeSet("full_auto");
      const url = pendingEngagement;
      setPendingEngagement(null);
      void initialize();
      launchEngagement(url);
    } catch (err) {
      setModeError(errorMessage(err));
    } finally {
      setSwitchingMode(false);
    }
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
          approvals={approvals}
          pendingDelete={pendingDelete}
          creatingSession={creatingSession}
          open={sidebarOpen}
          onSelect={(id) => {
            setPendingNew(false);
            setSelectedSession(id);
            if (window.innerWidth <= 760 && sidebarOpen) handleToggleSidebar();
          }}
          onNew={() => void newSession()}
          onDelete={(id) => void deleteSession(id)}
          onSettings={() => openSettings("general")}
          onToggleSidebar={handleToggleSidebar}
        />
      )}

      <main className="workspace">
        <header className="session-header">
          <div className="header-left">
            {!sidebarOpen && (
              <button
                type="button"
                className="icon-button ghost"
                title="Show sidebar (Ctrl+B)"
                aria-label="Show sidebar"
                onClick={handleToggleSidebar}
              >
                <Icon name="sessions" size={16} />
              </button>
            )}
            <div className="session-header-heading">
              <span className="session-header-title" title={activeTitle}>
                {activeTitle}
              </span>
              <span className="session-header-context" aria-label="Session scope, phase, and model">
                <button
                  type="button"
                  className={`header-context-btn${isScopeLocked ? " is-locked" : ""}`}
                  onClick={() => openDrawer("scope")}
                  title="Configure Scope & ROE for this session (Ctrl+J)"
                >
                  {isScopeLocked
                    ? `Scope locked · ${formatPhaseLabel(profile?.phase)}`
                    : "Scope unlocked · Intake"}
                </button>
                <span className="header-context-sep" aria-hidden="true">·</span>
                <button
                  type="button"
                  className="header-context-btn mono"
                  onClick={() => openSettings("model")}
                  title="Change model in Settings"
                >
                  {activeModelLabel}
                </button>
              </span>
            </div>
          </div>

          <div className="header-right">
            {isScopeLocked && activeSession && (
              <button
                type="button"
                className="button small header-action-btn"
                onClick={() => void togglePauseResume()}
                title={isPaused ? "Resume autonomous harness" : "Pause autonomous harness"}
              >
                <Icon name={isPaused ? "play" : "pause"} size={12} />
                <span>{isPaused ? "Resume" : "Pause"}</span>
              </button>
            )}
            {runStatus.busy && activeSession && (
              <button
                type="button"
                className="button small header-action-btn is-danger"
                onClick={stopTurn}
                disabled={stopping}
                title="Stop active turn (Esc)"
              >
                <Icon name="stop" size={12} />
                <span>{stopping ? "Stopping" : "Stop"}</span>
              </button>
            )}
            {connection !== "connected" && <ConnectionStatus connection={connection} />}
            {!sidebarOpen && (
              <button
                type="button"
                className="icon-button ghost"
                title="Open settings (Ctrl+,)"
                aria-label="Open settings"
                onClick={() => openSettings("general")}
              >
                <Icon name="settings" size={15} />
              </button>
            )}
            <button
              type="button"
              className={`button small header-drawer-btn${drawerOpen ? " is-active" : ""}`}
              title="Open Scope, Evidence & Report drawer (Ctrl+J)"
              aria-label="Open Scope and Report drawer"
              onClick={() => setDrawerOpen((v) => !v)}
            >
              <Icon name="layers" size={13} />
              <span>Scope &amp; Report</span>
              {drawerBadgeCount > 0 && (
                <span className="header-drawer-count mono tabular">· {drawerBadgeCount}</span>
              )}
            </button>
          </div>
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
              <Icon name="copy" size={14} />
            </button>
            <button
              type="button"
              className="icon-button ghost"
              aria-label="Dismiss error"
              onClick={dismissError}
            >
              <Icon name="close" size={14} />
            </button>
          </div>
        )}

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
            viewMode={viewMode}
            approvals={sessionApprovals}
            profile={profile}
            lockingScope={lockingScope}
            onLockAndStart={() => void lockScopeAndStart()}
            onReviewScope={() => openDrawer("scope")}
            decide={decide}
            onSelectStarter={handleSelectStarter}
          />
        )}

        <Composer
          busy={runStatus.busy}
          stopping={stopping}
          input={input}
          setInput={setInput}
          inputRef={composerInputRef}
          onSubmit={submit}
          onStartEngagement={startBriefIntake}
          onSteer={steer}
          onStop={stopTurn}
        />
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
        budget={budget}
        onEnsureSession={ensureSession}
        onRefreshSession={refreshSessionWorkspace}
        onSelectFinding={(finding) => setSelectedFinding(finding)}
        onLockAndStart={lockScopeAndStart}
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

      {pendingEngagement && (
        <Dialog
          title="Engagement requires Full auto"
          onClose={() => {
            if (!switchingMode) setPendingEngagement(null);
          }}
          className="finding-dialog"
        >
          <div className="dialog-header">
            <div className="dialog-title">
              <Icon name="alert" size={16} />
              <h2>Engagement requires Full auto</h2>
            </div>
            <button
              type="button"
              className="icon-button ghost"
              aria-label="Close engagement mode dialog"
              disabled={switchingMode}
              onClick={() => setPendingEngagement(null)}
            >
              <Icon name="close" size={16} />
            </button>
          </div>
          <div className="dialog-body finding-detail-body">
            <p className="finding-detail-copy">
              An engagement runs unattended role sessions and cannot approve tools mid-run, so
              Ask mode cannot complete it. Switching to Full auto saves the approval policy in
              Settings; scope and Rules of Engagement gates plus opt-in-only risky tools still
              apply to every call.
            </p>
            <p className="finding-detail-note mono">Target: {pendingEngagement}</p>
            {modeError && (
              <div className="notice notice-error" role="alert">
                <Icon name="alert" size={14} />
                <span>{modeError}</span>
              </div>
            )}
          </div>
          <div className="dialog-actions">
            <button
              type="button"
              className="button"
              disabled={switchingMode}
              onClick={() => setPendingEngagement(null)}
            >
              Cancel
            </button>
            <button
              type="button"
              className="button primary"
              disabled={switchingMode}
              onClick={() => void confirmFullAutoEngagement()}
            >
              <Icon name="play" size={14} />
              <span>{switchingMode ? "Switching…" : "Switch to Full auto & start"}</span>
            </button>
          </div>
        </Dialog>
      )}

      {settingsOpen && snapshot && (
        <SettingsDialog
          settings={snapshot.settings}
          theme={theme}
          setTheme={setTheme}
          viewMode={viewMode}
          onViewModeChange={setViewMode}
          initialTab={settingsTab}
          onSaved={() => {
            if (activeSession) {
              void budgetStatus(activeSession).then(setBudget).catch(() => {});
            }
          }}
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
