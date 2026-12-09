import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { applyTheme, useAppStore } from "./state/appStore";
import { useUiStore } from "./state/uiStore";
import { Icon } from "./components/Icon";
import { ConfirmDialog } from "./components/Dialog";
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
  TimelineItem,
} from "./lib/types";
import { applyRuntimeEvent, errorMessage, type RuntimeUiState } from "./lib/runtimeEvents";
import { looksLikeTargetUrl, summarizeError } from "./lib/format";
import { echoItem, mergeEchoes } from "./lib/timeline";
import { turnIsElsewhere, turnShowsActivity, visibleStream } from "./lib/turn";
import { Sidebar } from "./features/sidebar/Sidebar";
import { Timeline } from "./features/timeline/Timeline";
import { Composer } from "./features/composer/Composer";
import { StatusLine } from "./features/status/StatusLine";
import { CommandPalette, type PaletteCommand } from "./features/palette/CommandPalette";
import { Rail } from "./features/rail/Rail";
import { SettingsDialog } from "./features/settings/SettingsDialog";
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
  const paletteOpen = useUiStore((s) => s.paletteOpen);
  const viewMode = useUiStore((s) => s.viewMode);
  const toggleRail = useUiStore((s) => s.toggleRail);
  const setRailOpen = useUiStore((s) => s.setRailOpen);
  const toggleSidebar = useUiStore((s) => s.toggleSidebar);
  const setShortcutsOpen = useUiStore((s) => s.setShortcutsOpen);
  const setPaletteOpen = useUiStore((s) => s.setPaletteOpen);
  const toggleViewMode = useUiStore((s) => s.toggleViewMode);

  useEffect(() => {
    void initialize();
  }, [initialize]);

  // "system" clears the attribute, so the CSS media query owns the palette and
  // no listener is needed. An explicit choice is written once.
  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  const connected = connection === "connected" && snapshot !== null;
  const workspace = snapshot?.settings.workspace ?? ".";

  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [input, setInput] = useState("");
  const [selectedSession, setSelectedSession] = useState<string | null>(null);
  const [pendingNew, setPendingNew] = useState(false);
  const [runtime, setRuntime] = useState<RuntimeUiState>({
    status: { activeSession: null, busy: false },
    events: [],
  });
  const [approvals, setApprovals] = useState<ApprovalSummary[]>([]);
  const [deciding, setDeciding] = useState<string | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [messages, setMessages] = useState<TimelineItem[]>([]);
  const [echoes, setEchoes] = useState<TimelineItem[]>([]);
  const [creatingSession, setCreatingSession] = useState(false);
  const [stopping, setStopping] = useState(false);
  /** When the visible turn started, for the elapsed counter in the status line. */
  const [turnStartedAt, setTurnStartedAt] = useState<number | null>(null);
  const [stream, setStream] = useState<{ sessionId: string; text: string } | null>(null);
  const [budget, setBudget] = useState<BudgetStatus | null>(null);
  const [models, setModels] = useState<string[]>([]);
  // Bumped when a turn ends so the evidence surfaces read the store again.
  const [dataEpoch, setDataEpoch] = useState(0);
  const [pendingEngagement, setPendingEngagement] = useState<string | null>(null);
  const [confirmNewSession, setConfirmNewSession] = useState(false);
  /** Transient, non-fatal message shown as a warning notice. */
  const [notice, setNotice] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ id: string; title: string } | null>(null);

  const turnActiveRef = useRef(false);
  // S12: when the last terminal event was observed locally. The worker can
  // still report busy=true for a beat after emitting Finished; the poll
  // ignores busy within this grace window so the UI does not flicker back.
  const lastTerminalAtRef = useRef(0);
  const turnSessionRef = useRef<string | null>(null);
  const actionsRef = useRef({ newSession: async () => {}, stopTurn: () => {} });
  // Approvals decided in this window. The poll keeps returning them until the
  // backend acknowledges, and re-inserting a card the operator already answered
  // is the bug this set prevents.
  const decidedRef = useRef<Set<string>>(new Set());
  // Latest approvals/decide for the mount-once keyboard handler.
  const approvalsRef = useRef<ApprovalSummary[]>([]);
  const decidingRef = useRef<string | null>(null);
  const decideRef = useRef<
    (approval: ApprovalSummary, decision: "approve" | "deny") => void
  >(() => {});
  // The visible session, readable from event callbacks created once at mount.
  const activeSessionRef = useRef<string | null>(null);

  const { status: runStatus, events } = runtime;
  const firstSession = snapshot?.sessions[0]?.id ?? null;
  const activeSession = pendingNew
    ? null
    : (selectedSession ?? runStatus.activeSession ?? firstSession);
  const sessionLabel = (id: string) =>
    snapshot?.sessions.find((item) => item.id === id)?.title ?? id.slice(0, 8);
  const activeTitle = snapshot?.sessions.find((s) => s.id === activeSession)?.title ?? "New session";
  activeSessionRef.current = activeSession;
  const visibleMessages = useMemo(() => mergeEchoes(messages, echoes), [messages, echoes]);
  const sessionApprovals = approvals.filter((approval) => approval.sessionId === activeSession);
  approvalsRef.current = approvals;
  decidingRef.current = deciding;
  // The runtime runs one turn at a time; when it belongs to another session the
  // composer must not pretend Enter steers or stops what the operator sees.
  const busyElsewhere = turnIsElsewhere(runStatus, activeSession);
  const latestError = events
    .slice()
    .reverse()
    .find((event): event is Extract<RuntimeEvent, { kind: "error" }> => event.kind === "error");

  const handleEvent = useCallback((event: RuntimeEvent) => {
    if (event.kind === "started") {
      turnActiveRef.current = true;
      turnSessionRef.current = event.sessionId;
      // The turn belongs to one session and the stream is rendered in the
      // visible timeline, so the visible session must be the one that started.
      setSelectedSession(event.sessionId);
      setPendingNew(false);
      setStopping(false);
      setNotice(null);
      setTurnStartedAt((current) => current ?? Date.now());
      setStream({ sessionId: event.sessionId, text: "" });
      return;
    }
    if (event.kind === "delta") {
      const owner = turnSessionRef.current ?? event.sessionId;
      // Stream text carries its session: a turn running in the background must
      // never paint into the conversation the operator is looking at.
      if (event.sessionId === owner) {
        setStream((current) =>
          current && current.sessionId === event.sessionId
            ? { ...current, text: current.text + event.text }
            : { sessionId: event.sessionId, text: event.text },
        );
      }
      setRuntime((current) => applyRuntimeEvent(current, event));
      return;
    }
    if (event.kind === "toolAction") {
      // Engagement tool calls arrive outside the chat delta stream. They are
      // appended as collapsible step rows on the visible conversation.
      setMessages((current) => [
        ...current,
        {
          id: `tool-${Date.now()}-${current.length}`,
          kind: "tool",
          role: "tool",
          text: event.tool,
          ts: new Date().toISOString(),
          meta: JSON.stringify({
            tool: event.tool,
            target: event.target,
            ok: event.ok,
            detail: event.detail,
          }),
        },
      ]);
      setRuntime((current) => applyRuntimeEvent(current, event));
      return;
    }
    if (event.kind === "approvalRequired") {
      // UX criticism fix: approvals arrive as events now, not only via the
      // 1.5s poll. Refresh immediately and move focus to the decision.
      pendingApprovals()
        .then((items) => {
          setApprovals(items.filter((item) => !decidedRef.current.has(item.id)));
          requestAnimationFrame(() => {
            // T3: never steal focus from someone typing (or from an open
            // dialog). The a/d shortcut still decides without focus moves.
            const active = document.activeElement;
            const typing =
              active instanceof HTMLInputElement ||
              active instanceof HTMLTextAreaElement ||
              active instanceof HTMLSelectElement ||
              (active instanceof HTMLElement && active.isContentEditable);
            if (typing || document.querySelector('[role="dialog"]')) return;
            document
              .querySelector<HTMLButtonElement>(".approval-inline .button.primary, .approval-inline .button.danger")
              ?.focus();
          });
        })
        .catch(() => undefined);
      setRuntime((current) => applyRuntimeEvent(current, event));
      return;
    }
    if (event.kind === "status") {
      // S1: loopback warnings and finding notifications were dropped on the
      // floor. Warnings become a visible notice; findings refresh the rail.
      if (event.state.startsWith("warning:")) {
        setNotice(event.state.slice("warning:".length).trim());
      } else if (event.state.startsWith("finding ")) {
        setDataEpoch((value) => value + 1);
      }
      setRuntime((current) => applyRuntimeEvent(current, event));
      return;
    }
    if (event.kind === "finished" || event.kind === "error") {
      turnActiveRef.current = false;
      turnSessionRef.current = null;
      lastTerminalAtRef.current = Date.now();
      setStopping(false);
      setStream(null);
      setTurnStartedAt(null);
      // T2: a failed resume must resurrect the card. The backend may still
      // hold the approval pending; forgetting the local decision and
      // refetching makes the card visible again instead of filtered out
      // forever by decidedRef.
      if (event.kind === "error" && decidingRef.current) {
        decidedRef.current.delete(decidingRef.current);
        pendingApprovals()
          .then((items) => setApprovals(items.filter((item) => !decidedRef.current.has(item.id))))
          .catch(() => undefined);
      }
      setDeciding(null);
    }
    if (event.kind === "finished" && event.text.trim()) {
      // Only the visible conversation may receive the row. A reply for another
      // session is picked up when that session's history is loaded again.
      const visible = activeSessionRef.current;
      if (!event.sessionId || event.sessionId === visible) {
        setMessages((current) => [
          ...current,
          {
            id: `live-${Date.now()}`,
            kind: "assistant",
            role: "assistant",
            text: event.text,
            ts: new Date().toISOString(),
            meta: null,
          },
        ]);
      }
    }
    // A finished turn can add findings and a report; both surfaces read on
    // demand, so they need a reason to read again.
    if (event.kind === "finished") setDataEpoch((value) => value + 1);
    setRuntime((current) => applyRuntimeEvent(current, event));
  }, []);

  const reportError = useCallback(
    (cause: unknown, options: { sessionId?: string | null; preserveStatus?: boolean } = {}) => {
      const event: RuntimeEvent = {
        kind: "error",
        text: errorMessage(cause),
        ...(options.sessionId ? { sessionId: options.sessionId } : {}),
      };
      if (!options.preserveStatus) {
        turnActiveRef.current = false;
        turnSessionRef.current = null;
        setStopping(false);
        setTurnStartedAt(null);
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
    if (connection !== "connected") return undefined;
    const timer = window.setInterval(() => {
      runtimeStatus()
        .then((status) => {
          // The server decides whether anything is still running. A stop that
          // raced with a finished turn must not leave the composer disabled
          // behind a "Stopping…" label forever.
          if (!status.busy) setStopping(false);
          setRuntime((current) => {
            // S12 grace: a busy=true read within 750ms of a locally observed
            // terminal event is the worker's clear lagging the event, not a
            // new turn. Keep the local (idle) status.
            if (
              status.busy &&
              !turnActiveRef.current &&
              Date.now() - lastTerminalAtRef.current < 750
            ) {
              return current;
            }
            if (turnActiveRef.current && !status.busy) {
              return {
                ...current,
                status: {
                  ...current.status,
                  activeSession: status.activeSession ?? current.status.activeSession,
                },
              };
            }
            const sameSession = status.activeSession === current.status.activeSession;
            // An idle, unchanged status must not re-render the app: doing so
            // re-ran the whole transcript twice a second for no gain. While
            // busy the re-render is kept, because the elapsed counter reads it.
            if (sameSession && !status.busy && !current.status.busy) return current;
            return { ...current, status };
          });
        })
        .catch((cause: unknown) => reportError(cause, { preserveStatus: true }));

      pendingApprovals()
        .then((items) => {
          const known = new Set(items.map((item) => item.id));
          // Forget decided ids the backend has already dropped, so the set does
          // not grow for the lifetime of the window.
          for (const id of decidedRef.current) {
            if (!known.has(id)) decidedRef.current.delete(id);
          }
          setApprovals(items.filter((item) => !decidedRef.current.has(item.id)));
        })
        .catch((cause: unknown) => reportError(cause, { preserveStatus: true }));

      if (activeSession) {
        budgetStatus(activeSession)
          .then(setBudget)
          .catch((cause: unknown) => reportError(cause, { preserveStatus: true }));
      } else {
        setBudget(null);
      }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [activeSession, connection, reportError]);

  useEffect(() => {
    let active = true;
    if (!activeSession) {
      setMessages([]);
      setStream(null);
      return undefined;
    }
    // A message the operator just sent is echoed locally; the store is the
    // source of truth, so a reloaded history replaces the echoes it contains.
    sessionHistory(activeSession)
      .then((items) => {
        if (!active) return;
        setMessages(items);
        // Anything the store now holds must not also linger as an echo.
        setEchoes((current) => mergeEchoes(items, current).slice(items.length));
      })
      .catch((cause: unknown) => {
        if (!active) return;
        setMessages([]);
        reportError(cause, { preserveStatus: true });
      });
    return () => {
      active = false;
    };
  }, [activeSession, reportError]);

  useEffect(() => {
    let active = true;
    if (!activeSession) {
      setFindings([]);
      return undefined;
    }
    findingsList(activeSession)
      .then((items) => {
        if (active) setFindings(items);
      })
      .catch((cause: unknown) => {
        if (!active) return;
        setFindings([]);
        reportError(cause, { preserveStatus: true });
      });
    return () => {
      active = false;
    };
  }, [activeSession, dataEpoch, reportError]);

  useEffect(() => {
    if (connection !== "connected") return;
    modelsList()
      .then(setModels)
      .catch(() => setModels([]));
  }, [connection]);

  // The model list refreshes itself: once when the app connects and again
  // whenever the settings dialog closes, so no reload button is needed.
  const settingsWasOpen = useRef(false);
  useEffect(() => {
    if (settingsOpen) {
      settingsWasOpen.current = true;
    } else if (settingsWasOpen.current) {
      settingsWasOpen.current = false;
      modelsList()
        .then(setModels)
        .catch(() => setModels([]));
    }
  }, [settingsOpen]);

  const createSession = useCallback(async () => {
    if (creatingSession) return;
    setCreatingSession(true);
    setInput("");
    setNotice(null);
    setEchoes([]);
    // Runtime state is global and still describes a turn that may be running in
    // another session; creating a view must never erase it.
    try {
      const id = await sessionCreate();
      await initialize();
      setSelectedSession(id);
      setPendingNew(false);
      setMessages([]);
      setStream(null);
    } catch (cause) {
      reportError(cause);
      setPendingNew(true);
      setSelectedSession(null);
    } finally {
      setCreatingSession(false);
    }
  }, [creatingSession, initialize, reportError]);

  // Ctrl+N and the New session button share one guard: a draft is work, and
  // silently discarding it is not an acceptable way to start a session.
  const requestNewSession = useCallback(async () => {
    if (creatingSession) return;
    if (input.trim()) {
      setConfirmNewSession(true);
      return;
    }
    await createSession();
  }, [createSession, creatingSession, input]);

  const stopTurn = useCallback(() => {
    const session = turnSessionRef.current ?? activeSession;
    if (!session) {
      turnActiveRef.current = false;
      turnSessionRef.current = null;
      setRuntime((current) => ({ ...current, status: { ...current.status, busy: false } }));
      return;
    }
    setStopping(true);
    runtimeStop(session).catch((cause: unknown) => reportError(cause, { sessionId: session }));
  }, [activeSession, reportError]);

  const beginTurn = (request: Promise<void>, session: string | null) => {
    turnActiveRef.current = true;
    turnSessionRef.current = session;
    setStopping(false);
    setTurnStartedAt(Date.now());
    setRuntime((current) => ({ ...current, status: { ...current.status, busy: true } }));
    request.catch((cause: unknown) => reportError(cause, { sessionId: session }));
  };

  const submit = () => {
    if (!connected) return;
    if (runStatus.busy) {
      // Enter means "stop the turn you are watching". A turn in another session
      // must never be stopped by keystrokes aimed at this one.
      if (busyElsewhere) {
        setNotice(
          `A turn is running in ${sessionLabel(runStatus.activeSession ?? "")}. Open it to steer or stop it.`,
        );
        return;
      }
      stopTurn();
      return;
    }
    const text = input.trim();
    if (!text) return;
    // A bare target URL is an engagement, which is not undoable: confirm first
    // instead of turning a paste into an action.
    if (looksLikeTargetUrl(text)) {
      setPendingEngagement(text);
      return;
    }
    setInput("");
    setNotice(null);
    setEchoes((current) => [...current, echoItem("user", text)]);
    setPendingNew(false);
    const request = activeSession
      ? runtimeChatSend(activeSession, text, workspace, handleEvent)
      : runtimeChat(text, handleEvent);
    beginTurn(request, activeSession);
  };

  const startEngagement = (url: string) => {
    setPendingEngagement(null);
    setInput("");
    setNotice(null);
    setEchoes((current) => [...current, echoItem("user", url)]);
    setPendingNew(false);
    beginTurn(engagementStart(url, workspace, handleEvent), activeSession);
  };

  const steer = () => {
    const session = turnSessionRef.current ?? activeSession;
    const text = input.trim();
    if (!session || !text) return;
    // A steer is delivered to the running turn. If that turn is in another
    // session, the acknowledgement would land in the conversation on screen
    // while the instruction went somewhere else.
    if (busyElsewhere) {
      setNotice(
        `A turn is running in ${sessionLabel(runStatus.activeSession ?? "")}. Open it to steer it.`,
      );
      return;
    }
    const note = echoItem("steer", text);
    setEchoes((current) => [...current, note]);
    setInput("");
    runtimeSteer(session, text).catch((cause: unknown) => {
      // The instruction never landed: hand the operator their words back and
      // drop the acknowledgement instead of leaving an empty box.
      setInput((current) => (current.trim() ? current : text));
      setEchoes((current) => current.filter((item) => item.id !== note.id));
      reportError(cause, { sessionId: session });
    });
  };

  const deleteSession = async (id: string) => {
    setDeleteTarget(null);
    try {
      await sessionDelete(id);
      if (activeSession === id) {
        setSelectedSession(null);
        setPendingNew(true);
        setMessages([]);
        setEchoes([]);
        setStream(null);
      }
      await initialize();
    } catch (cause) {
      reportError(cause);
    }
  };

  const decide = (approval: ApprovalSummary, decision: "approve" | "deny") => {
    decidedRef.current.add(approval.id);
    setDeciding(approval.id);
    turnActiveRef.current = true;
    turnSessionRef.current = approval.sessionId;
    // A decision resumes that session: make it the visible one so its reply
    // cannot land in another session's timeline.
    setSelectedSession(approval.sessionId);
    setPendingNew(false);
    setStopping(false);
    setTurnStartedAt(Date.now());
    setApprovals((current) => current.filter((item) => item.id !== approval.id));
    setRuntime((current) => ({
      ...current,
      status: { activeSession: approval.sessionId, busy: true },
    }));
    runtimeDecide(approval.sessionId, decision, handleEvent, approval.id)
      .catch((cause: unknown) => {
        // The card is gone from the screen, so a failed decision has to come
        // back somewhere visible: the notice bar and the next poll.
        decidedRef.current.delete(approval.id);
        setDeciding(null);
        // Put the card back at once instead of waiting up to 1.5s for the poll.
        pendingApprovals()
          .then((items) => setApprovals(items.filter((item) => !decidedRef.current.has(item.id))))
          .catch(() => undefined);
        reportError(cause, { sessionId: approval.sessionId });
      });
  };

  const changeMode = (mode: string) => {
    void modeSet(mode)
      .then(() => initialize())
      .catch((cause: unknown) => reportError(cause, { preserveStatus: true }));
  };

  const changeModel = (model: string) => {
    void modelSet(model)
      .then(() => initialize())
      .catch((cause: unknown) => reportError(cause, { preserveStatus: true }));
  };

  const dismissError = () => {
    setRuntime((current) => {
      const index = current.events.map((event) => event.kind).lastIndexOf("error");
      return index < 0 ? current : { ...current, events: current.events.filter((_, i) => i !== index) };
    });
  };

  actionsRef.current = { newSession: requestNewSession, stopTurn };
  decideRef.current = decide;

  const paletteCommands: PaletteCommand[] = [
    {
      id: "new-session",
      label: "New session",
      hint: "Ctrl+N",
      icon: "plus",
      run: () => void requestNewSession(),
    },
    {
      id: "toggle-sidebar",
      label: "Toggle sidebar",
      hint: "Ctrl+B",
      icon: "sessions",
      run: toggleSidebar,
    },
    {
      id: "toggle-rail",
      label: "Toggle session rail (findings & report)",
      hint: "Ctrl+J",
      icon: "finding",
      run: toggleRail,
    },
    {
      id: "toggle-view",
      label: viewMode === "verbose" ? "Hide activity detail" : "Show activity detail",
      icon: "eye",
      run: toggleViewMode,
    },
    {
      id: "open-settings",
      label: "Open settings",
      icon: "settings",
      run: () => setSettingsOpen(true),
    },
    {
      id: "open-shortcuts",
      label: "Keyboard shortcuts",
      hint: "Ctrl+/",
      icon: "core",
      run: () => setShortcutsOpen(true),
    },
    ...(runStatus.busy
      ? [
          {
            id: "stop-turn",
            label: "Stop the running turn",
            hint: "Esc",
            icon: "stop" as const,
            run: stopTurn,
          },
        ]
      : []),
    ...(snapshot?.sessions.map((session) => ({
      id: `session-${session.id}`,
      label: `Open session: ${session.title}`,
      hint: session.id.slice(0, 8),
      icon: "sessions" as const,
      run: () => {
        setSelectedSession(session.id);
        setPendingNew(false);
        if (session.id !== activeSession) setEchoes([]);
        setNotice(null);
      },
    })) ?? []),
  ];

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const mod = event.ctrlKey || event.metaKey;
      const key = event.key.toLowerCase();
      // UX fix: decide the visible session's pending approval from the
      // keyboard — `a` approve, `d` deny — but never while typing or while
      // a dialog owns the keyboard.
      if (!mod && (key === "a" || key === "d")) {
        const target = event.target as HTMLElement | null;
        const typing =
          target instanceof HTMLInputElement ||
          target instanceof HTMLTextAreaElement ||
          target instanceof HTMLSelectElement ||
          target?.isContentEditable;
        if (!typing && !document.querySelector('[role="dialog"]')) {
          const pending = approvalsRef.current.find(
            (approval) => approval.sessionId === activeSessionRef.current,
          );
          if (pending && !decidingRef.current) {
            event.preventDefault();
            decideRef.current(pending, key === "a" ? "approve" : "deny");
            return;
          }
        }
      }
      if (mod && key === "k") {
        event.preventDefault();
        setPaletteOpen(true);
      }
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
        document.querySelector<HTMLButtonElement>(".footer-model button")?.focus();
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
    <div
      className={`app-shell${railOpen ? " rail-open" : " rail-closed"}${sidebarOpen ? "" : " sidebar-closed"}`}
    >
      {sidebarOpen && (
        <Sidebar
          sessions={snapshot?.sessions ?? []}
          activeSession={activeSession}
          approvals={approvals}
          busySession={runStatus.activeSession}
          busy={runStatus.busy}
          creatingSession={creatingSession}
          onSelect={(id) => {
            setPendingNew(false);
            setSelectedSession(id);
            // Echoes belong to the session that produced them; switching must
            // not carry one operator line into another conversation.
            if (id !== activeSession) setEchoes([]);
            setNotice(null);
          }}
          onNew={() => void requestNewSession()}
          onDelete={(id) =>
            setDeleteTarget({
              id,
              title: snapshot?.sessions.find((session) => session.id === id)?.title ?? id.slice(0, 8),
            })
          }
          onSettings={() => setSettingsOpen(true)}
          onShortcuts={() => setShortcutsOpen(true)}
        />
      )}

      <main className="workspace">
        <header className="session-header">
          <button
            type="button"
            className="icon-button ghost"
            title="Toggle sidebar (Ctrl+B)"
            aria-label="Toggle sidebar"
            aria-pressed={sidebarOpen}
            onClick={toggleSidebar}
          >
            <Icon name="sessions" size={16} />
          </button>
          <span className="session-header-title" title={activeTitle}>
            {activeTitle}
          </span>
          {/* UX fix: a single status source. The header shows only a
              presence dot; the phase/elapsed/spend detail lives in the
              StatusLine above the composer. */}
          <span
            className={`header-dot${runStatus.busy ? " is-busy" : ""}${runStatus.busy && runStatus.activeSession && runStatus.activeSession !== activeSession ? " is-elsewhere" : ""}`}
            title={
              runStatus.busy
                ? stopping
                  ? "Stopping…"
                  : runStatus.activeSession && runStatus.activeSession !== activeSession
                    ? `Running in ${sessionLabel(runStatus.activeSession)}`
                    : "Running"
                : connected
                  ? "Ready"
                  : "Connecting…"
            }
            aria-label={
              runStatus.busy
                ? stopping
                  ? "Stopping"
                  : runStatus.activeSession && runStatus.activeSession !== activeSession
                    ? `Running in another session`
                    : "Running"
                : connected
                  ? "Ready"
                  : "Connecting"
            }
          />
          {!railOpen && (
            <button
              type="button"
              className="icon-button ghost"
              title="Show session rail (Ctrl+J)"
              aria-label="Show session rail"
              onClick={() => setRailOpen(true)}
            >
              <Icon name="core" size={16} />
            </button>
          )}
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
              title="Dismiss"
              aria-label="Dismiss error"
              onClick={dismissError}
            >
              <Icon name="close" size={14} />
            </button>
          </div>
        )}

        {notice && (
          <div className="notice notice-warning" role="status">
            <Icon name="alert" size={14} />
            <span>{notice}</span>
            <button
              type="button"
              className="icon-button ghost"
              title="Dismiss"
              aria-label="Dismiss message"
              onClick={() => setNotice(null)}
            >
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
              <button type="button" className="button primary" onClick={() => void initialize()}>
                <Icon name="refresh" size={14} /> Retry
              </button>
            </div>
          </div>
        ) : (
          <Timeline
            messages={visibleMessages}
            stream={visibleStream(stream, activeSession)}
            busy={turnShowsActivity(runStatus, activeSession)}
            stopping={stopping}
            viewMode={viewMode}
            approvals={sessionApprovals}
            deciding={deciding}
            elapsedMs={turnStartedAt ? Date.now() - turnStartedAt : null}
            decide={decide}
            onToggleViewMode={toggleViewMode}
            onPromptPick={(prompt) => setInput(prompt)}
          />
        )}

        <StatusLine
          phase={
            stopping
              ? "stopping"
              : runStatus.busy
                ? sessionApprovals.length
                  ? "waiting-approval"
                  : "working"
                : null
          }
          startedAt={turnStartedAt}
          budget={budget}
          onStop={stopTurn}
        />

        <Composer
          mode={snapshot?.settings.mode ?? "full_auto"}
          models={models}
          model={snapshot?.settings.defaultModel ?? null}
          budget={budget}
          busy={runStatus.busy}
          stopping={stopping}
          connected={connected}
          busyElsewhere={busyElsewhere}
          input={input}
          setInput={setInput}
          onModeChange={changeMode}
          onModelChange={changeModel}
          onSubmit={submit}
          onSteer={steer}
          onStop={stopTurn}
        />
      </main>

      {railOpen && (
        <Rail
          sessionId={activeSession}
          findings={findings}
          epoch={dataEpoch}
          onClose={() => setRailOpen(false)}
        />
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
      {paletteOpen && (
        <CommandPalette commands={paletteCommands} onClose={() => setPaletteOpen(false)} />
      )}

      {pendingEngagement && (
        <ConfirmDialog
          title="Start an engagement?"
          message={`This starts a supervised engagement against ${pendingEngagement} with the current policy and workspace. It is not a chat message.`}
          confirmLabel="Start engagement"
          onConfirm={() => startEngagement(pendingEngagement)}
          onCancel={() => setPendingEngagement(null)}
        />
      )}
      {confirmNewSession && (
        <ConfirmDialog
          title="Discard this draft?"
          message="Starting a new session clears the message you have typed."
          confirmLabel="Discard and start"
          tone="danger"
          onConfirm={() => {
            setConfirmNewSession(false);
            setInput("");
            void createSession();
          }}
          onCancel={() => setConfirmNewSession(false)}
        />
      )}
      {deleteTarget && (
        <ConfirmDialog
          title="Delete this session?"
          message={`“${deleteTarget.title}” and its messages are removed permanently. A running turn is stopped first.`}
          confirmLabel="Delete"
          tone="danger"
          onConfirm={() => void deleteSession(deleteTarget.id)}
          onCancel={() => setDeleteTarget(null)}
        />
      )}
    </div>
  );
}
