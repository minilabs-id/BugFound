import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import { Icon } from "../../components/Icon";
import { tabIndexForKey } from "../../lib/tabs";
import { useFocusTrap } from "../../lib/useFocusTrap";
import {
  auditEvents,
  evidenceBindFinding,
  evidenceReplay,
  reportRead,
  sessionImportBrief,
  sessionProfileSave,
  sessionScopeLock,
} from "../../lib/ipc";
import { errorMessage } from "../../lib/runtimeEvents";
import type {
  AuditEventView,
  EvidenceCapture,
  EvidenceDiff,
  FindingSummary,
  HarnessPhase,
  ReportView,
  SessionProfile,
} from "../../lib/types";

export type DrawerTab = "scope" | "evidence" | "report";

interface Props {
  open: boolean;
  tab: DrawerTab;
  onTabChange: (tab: DrawerTab) => void;
  onClose: () => void;
  sessionId: string | null;
  profile: SessionProfile | null;
  evidence: EvidenceCapture[];
  diffs: EvidenceDiff[];
  findings: FindingSummary[];
  onEnsureSession: () => Promise<string>;
  onRefreshSession: (sessionId: string) => Promise<void>;
  onSelectFinding: (finding: FindingSummary) => void;
}

const ALL_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
const DRAWER_TABS: DrawerTab[] = ["scope", "evidence", "report"];

const PHASE_OPTIONS: { value: HarnessPhase; label: string }[] = [
  { value: "intake", label: "Intake — reading brief" },
  { value: "recon", label: "Recon — mapping surface" },
  { value: "mapping", label: "Mapping — attack surface" },
  { value: "hypothesis", label: "Hypothesis — candidate bugs" },
  { value: "verification", label: "Verification — proving impact" },
  { value: "reporting", label: "Reporting — writing findings" },
];

function parseLines(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((line) => line.trim())
    .filter(Boolean);
}

interface ScopeDraft {
  programName: string;
  programUrl: string;
  tlpLabel: string;
  inScopeText: string;
  outOfScopeText: string;
  allowedMethods: string[];
  maxRps: string;
  allowNetworkWrite: boolean;
  roeNotes: string;
  phase: HarnessPhase;
}

const SCOPE_DRAFT_PREFIX = "bugfound.scopeDraft.";

function scopeDraftKey(sessionId: string): string {
  return `${SCOPE_DRAFT_PREFIX}${sessionId}`;
}

function draftFromProfile(profile: SessionProfile | null): ScopeDraft {
  return {
    programName: profile?.programName ?? "",
    programUrl: profile?.programUrl ?? "",
    tlpLabel: profile?.tlpLabel ?? "TLP:RED",
    inScopeText: (profile?.inScope ?? []).join("\n"),
    outOfScopeText: (profile?.outOfScope ?? []).join("\n"),
    allowedMethods: profile?.allowedMethods?.length
      ? profile.allowedMethods
      : ["GET", "HEAD", "OPTIONS"],
    maxRps: String(profile?.maxRps ?? 5),
    allowNetworkWrite: Boolean(profile?.allowNetworkWrite),
    roeNotes: profile?.roeNotes ?? "",
    phase: profile?.phase ?? "intake",
  };
}

function draftSignature(draft: ScopeDraft): string {
  const rps = Math.max(1, Math.min(30, Number(draft.maxRps) || 5));
  return JSON.stringify({
    programName: draft.programName.trim(),
    programUrl: draft.programUrl.trim(),
    tlpLabel: draft.tlpLabel,
    inScope: parseLines(draft.inScopeText),
    outOfScope: parseLines(draft.outOfScopeText),
    allowedMethods: [...draft.allowedMethods].sort(),
    maxRps: rps,
    allowNetworkWrite: draft.allowNetworkWrite,
    roeNotes: draft.roeNotes.trim(),
    phase: draft.phase,
  });
}

function readScopeDraft(sessionId: string): ScopeDraft | null {
  try {
    const raw = window.sessionStorage.getItem(scopeDraftKey(sessionId));
    if (!raw) return null;
    const value = JSON.parse(raw) as Partial<ScopeDraft>;
    const phase = PHASE_OPTIONS.some((option) => option.value === value.phase)
      ? (value.phase as HarnessPhase)
      : "intake";
    return {
      programName: typeof value.programName === "string" ? value.programName : "",
      programUrl: typeof value.programUrl === "string" ? value.programUrl : "",
      tlpLabel: typeof value.tlpLabel === "string" ? value.tlpLabel : "TLP:RED",
      inScopeText: typeof value.inScopeText === "string" ? value.inScopeText : "",
      outOfScopeText: typeof value.outOfScopeText === "string" ? value.outOfScopeText : "",
      allowedMethods: Array.isArray(value.allowedMethods)
        ? value.allowedMethods.filter((method): method is string => typeof method === "string")
        : ["GET", "HEAD", "OPTIONS"],
      maxRps: typeof value.maxRps === "string" ? value.maxRps : "5",
      allowNetworkWrite: Boolean(value.allowNetworkWrite),
      roeNotes: typeof value.roeNotes === "string" ? value.roeNotes : "",
      phase,
    };
  } catch {
    return null;
  }
}

function writeScopeDraft(sessionId: string, draft: ScopeDraft) {
  try {
    window.sessionStorage.setItem(scopeDraftKey(sessionId), JSON.stringify(draft));
  } catch {
    // Storage can be unavailable; the in-memory form still works.
  }
}

function clearScopeDraft(sessionId: string) {
  try {
    window.sessionStorage.removeItem(scopeDraftKey(sessionId));
  } catch {
    // Ignore unavailable storage.
  }
}

function parseHeadersText(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (key && val) out[key] = val;
  }
  return out;
}

function defaultUrlForScope(inScope: string[]): string {
  const first = inScope[0];
  if (!first) return "";
  if (first.startsWith("http://") || first.startsWith("https://")) return first;
  const host = first.startsWith("*.") ? `app.${first.slice(2)}` : first;
  return `https://${host}/`;
}

function statusTone(code: number): string {
  if (code >= 200 && code < 300) return "is-ok";
  if (code >= 300 && code < 400) return "is-warn";
  if (code >= 400) return "is-bad";
  return "";
}

export function WorkspaceDrawer({
  open,
  tab,
  onTabChange,
  onClose,
  sessionId,
  profile,
  evidence,
  diffs,
  findings,
  onEnsureSession,
  onRefreshSession,
  onSelectFinding,
}: Props) {
  const drawerRef = useRef<HTMLElement | null>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useFocusTrap({
    enabled: open,
    containerRef: drawerRef,
    onClose,
    initialFocusSelector: 'button[aria-label="Close drawer"]',
    inertExcludeSelector: ".workspace-drawer-backdrop",
  });

  // Scope & ROE state
  const [importUrl, setImportUrl] = useState("");
  const [importText, setImportText] = useState("");
  const [showPasteBrief, setShowPasteBrief] = useState(false);
  const [importing, setImporting] = useState(false);
  const [importStatus, setImportStatus] = useState<{ tone: "ok" | "err"; text: string } | null>(null);

  const [programName, setProgramName] = useState("");
  const [programUrl, setProgramUrl] = useState("");
  const [tlpLabel, setTlpLabel] = useState("TLP:RED");
  const [inScopeText, setInScopeText] = useState("");
  const [outOfScopeText, setOutOfScopeText] = useState("");
  const [allowedMethods, setAllowedMethods] = useState<string[]>(["GET", "HEAD", "OPTIONS"]);
  const [maxRps, setMaxRps] = useState("5");
  const [allowNetworkWrite, setAllowNetworkWrite] = useState(false);
  const [roeNotes, setRoeNotes] = useState("");
  const [phase, setPhase] = useState<HarnessPhase>("intake");
  const [savingScope, setSavingScope] = useState(false);
  const [lockingScope, setLockingScope] = useState(false);
  const [scopeFeedback, setScopeFeedback] = useState<{ tone: "ok" | "err"; text: string } | null>(null);

  // Evidence & Replay state
  const [selectedCaptureId, setSelectedCaptureId] = useState<string | null>(null);
  const [replayMethod, setReplayMethod] = useState("GET");
  const [replayUrl, setReplayUrl] = useState("");
  const [replayHeaders, setReplayHeaders] = useState("Accept: application/json");
  const [replayBody, setReplayBody] = useState("");
  const [replaying, setReplaying] = useState(false);
  const [replayError, setReplayError] = useState("");
  const [activeDiff, setActiveDiff] = useState<EvidenceDiff | null>(null);
  const [bindingFindingId, setBindingFindingId] = useState("");
  const [bindFeedback, setBindFeedback] = useState("");

  // Report state
  const [report, setReport] = useState<ReportView | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState("");
  const [copiedReport, setCopiedReport] = useState(false);
  const [auditList, setAuditList] = useState<AuditEventView[]>([]);
  const [showAudit, setShowAudit] = useState(false);

  const currentDraft = useMemo<ScopeDraft>(
    () => ({
      programName,
      programUrl,
      tlpLabel,
      inScopeText,
      outOfScopeText,
      allowedMethods,
      maxRps,
      allowNetworkWrite,
      roeNotes,
      phase,
    }),
    [
      programName,
      programUrl,
      tlpLabel,
      inScopeText,
      outOfScopeText,
      allowedMethods,
      maxRps,
      allowNetworkWrite,
      roeNotes,
      phase,
    ],
  );
  const isScopeDirty = useMemo(
    () => draftSignature(currentDraft) !== draftSignature(draftFromProfile(profile)),
    [currentDraft, profile],
  );
  const currentDraftRef = useRef(currentDraft);
  currentDraftRef.current = currentDraft;
  const isScopeDirtyRef = useRef(isScopeDirty);
  isScopeDirtyRef.current = isScopeDirty;
  const sessionIdRef = useRef(sessionId);
  const lastProfileSignatureRef = useRef("");

  const applyScopeDraft = useCallback((draft: ScopeDraft) => {
    setProgramName(draft.programName);
    setProgramUrl(draft.programUrl);
    setTlpLabel(draft.tlpLabel);
    setInScopeText(draft.inScopeText);
    setOutOfScopeText(draft.outOfScopeText);
    setAllowedMethods(draft.allowedMethods);
    setMaxRps(draft.maxRps);
    setAllowNetworkWrite(draft.allowNetworkWrite);
    setRoeNotes(draft.roeNotes);
    setPhase(draft.phase);
  }, []);

  // Sync scope form with the session profile, preserving unsaved drafts across
  // session switches instead of silently overwriting them.
  useEffect(() => {
    const previous = sessionIdRef.current;
    const nextId = profile?.sessionId ?? sessionId ?? null;
    const profileDraft = draftFromProfile(profile);
    const profileSignature = draftSignature(profileDraft);
    if (previous === nextId && profileSignature === lastProfileSignatureRef.current) return;

    if (isScopeDirtyRef.current && previous) {
      writeScopeDraft(previous, currentDraftRef.current);
    }
    sessionIdRef.current = nextId;
    lastProfileSignatureRef.current = profileSignature;
    const restored = nextId ? readScopeDraft(nextId) : null;
    applyScopeDraft(restored ?? profileDraft);
    setScopeFeedback(
      restored
        ? { tone: "ok", text: "Restored unsaved Scope & ROE draft for this session." }
        : null,
    );
    setImportStatus(null);
  }, [applyScopeDraft, profile, sessionId]);

  useEffect(() => {
    if (!isScopeDirty) return;
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [isScopeDirty]);

  // Keep selected capture valid & prefill replay form
  const selectedCapture = useMemo(
    () => evidence.find((item) => item.id === selectedCaptureId) ?? evidence[0] ?? null,
    [evidence, selectedCaptureId],
  );

  useEffect(() => {
    if (selectedCapture) {
      setSelectedCaptureId(selectedCapture.id);
      setReplayMethod(selectedCapture.method || "GET");
      setReplayUrl(selectedCapture.url);
      setBindingFindingId(selectedCapture.findingId ?? findings[0]?.id ?? "");
      const matchingDiff =
        diffs.find(
          (d) =>
            d.replayCaptureId === selectedCapture.id ||
            d.baselineCaptureId === selectedCapture.id,
        ) ?? diffs[0] ?? null;
      setActiveDiff(matchingDiff);
    } else {
      setSelectedCaptureId(null);
      setReplayMethod(profile?.allowedMethods[0] ?? "GET");
      setReplayUrl(defaultUrlForScope(profile?.inScope ?? []));
      setActiveDiff(diffs[0] ?? null);
    }
  }, [selectedCapture, diffs, findings, profile?.allowedMethods, profile?.inScope]);

  // Load report + audit when Report tab opens
  const loadReportData = useCallback(async () => {
    if (!sessionId) {
      setReport(null);
      setAuditList([]);
      setReportError("");
      return;
    }
    setReportLoading(true);
    setReportError("");
    try {
      const [rep, events] = await Promise.all([
        reportRead(sessionId).catch(() => null),
        auditEvents(sessionId, 40).catch(() => []),
      ]);
      setReport(rep);
      setAuditList(events);
    } catch (err) {
      setReportError(errorMessage(err));
    } finally {
      setReportLoading(false);
    }
  }, [sessionId]);

  useEffect(() => {
    if (open && tab === "report") {
      void loadReportData();
    }
  }, [open, tab, loadReportData, evidence.length, findings.length, profile?.scopeStatus]);

  const handleTabKey = (event: KeyboardEvent<HTMLButtonElement>, current: number) => {
    const next = tabIndexForKey(event.key, current, DRAWER_TABS.length);
    if (next === null) return;
    event.preventDefault();
    onTabChange(DRAWER_TABS[next]);
    tabRefs.current[next]?.focus();
  };

  const toggleMethod = (method: string) => {
    setAllowedMethods((current) => {
      if (current.includes(method)) {
        const next = current.filter((m) => m !== method);
        return next.length > 0 ? next : current;
      }
      return [...current, method];
    });
  };

  const handleImportBrief = async () => {
    if (!importUrl.trim() && !importText.trim()) {
      setImportStatus({ tone: "err", text: "Enter a public program URL or paste brief text." });
      return;
    }
    setImporting(true);
    setImportStatus(null);
    try {
      const targetSessionId = await onEnsureSession();
      const res = await sessionImportBrief(targetSessionId, {
        url: importUrl.trim() || undefined,
        rawText: importText.trim() || undefined,
      });
      await onRefreshSession(targetSessionId);
      setImportStatus({ tone: "ok", text: res.summary });
      setImportText("");
    } catch (err) {
      setImportStatus({ tone: "err", text: errorMessage(err) });
    } finally {
      setImporting(false);
    }
  };

  const saveDraftProfile = async (): Promise<string> => {
    const targetSessionId = await onEnsureSession();
    const parsedRps = Math.max(1, Math.min(30, Number(maxRps) || 5));
    await sessionProfileSave(targetSessionId, {
      programName,
      programUrl,
      tlpLabel,
      inScope: parseLines(inScopeText),
      outOfScope: parseLines(outOfScopeText),
      allowedMethods,
      maxRps: parsedRps,
      allowNetworkWrite,
      roeNotes,
      phase,
    });
    return targetSessionId;
  };

  const handleSaveScope = async () => {
    setSavingScope(true);
    setScopeFeedback(null);
    try {
      const targetSessionId = await saveDraftProfile();
      await onRefreshSession(targetSessionId);
      clearScopeDraft(targetSessionId);
      setScopeFeedback({ tone: "ok", text: "Session Scope & ROE saved." });
    } catch (err) {
      setScopeFeedback({ tone: "err", text: errorMessage(err) });
    } finally {
      setSavingScope(false);
    }
  };

  const handleToggleScopeLock = async () => {
    setLockingScope(true);
    setScopeFeedback(null);
    try {
      const targetSessionId = await saveDraftProfile();
      const willLock = profile?.scopeStatus !== "locked";
      await sessionScopeLock(targetSessionId, willLock);
      await onRefreshSession(targetSessionId);
      clearScopeDraft(targetSessionId);
      setScopeFeedback({
        tone: "ok",
        text: willLock
          ? "Scope locked — chat tools and HTTP replay now follow this Scope & ROE."
          : "Scope unlocked — chat network tools are fail-closed until you lock again.",
      });
    } catch (err) {
      setScopeFeedback({ tone: "err", text: errorMessage(err) });
    } finally {
      setLockingScope(false);
    }
  };

  const handleDiscardDraft = () => {
    if (sessionIdRef.current) clearScopeDraft(sessionIdRef.current);
    applyScopeDraft(draftFromProfile(profile));
    setScopeFeedback({ tone: "ok", text: "Unsaved draft discarded." });
  };

  const handleRunReplay = async () => {
    if (!sessionId) return;
    setReplaying(true);
    setReplayError("");
    try {
      const result = await evidenceReplay(sessionId, {
        baselineCaptureId: selectedCapture?.id,
        method: replayMethod,
        url: replayUrl.trim(),
        headers: parseHeadersText(replayHeaders),
        body: replayBody.trim() || undefined,
      });
      await onRefreshSession(sessionId);
      setSelectedCaptureId(result.capture.id);
      if (result.diff) {
        setActiveDiff(result.diff);
      }
    } catch (err) {
      setReplayError(errorMessage(err));
    } finally {
      setReplaying(false);
    }
  };

  const handleBindFinding = async () => {
    if (!sessionId || !selectedCapture || !bindingFindingId) return;
    setBindFeedback("");
    try {
      await evidenceBindFinding(sessionId, selectedCapture.id, bindingFindingId);
      await onRefreshSession(sessionId);
      setBindFeedback(`Attached to ${bindingFindingId}`);
    } catch (err) {
      setBindFeedback(errorMessage(err));
    }
  };

  const handleCopyReport = async () => {
    if (!report?.text) return;
    try {
      await navigator.clipboard.writeText(report.text);
      setCopiedReport(true);
      window.setTimeout(() => setCopiedReport(false), 1600);
    } catch {
      // Clipboard may be unavailable.
    }
  };

  const handleDownloadReport = () => {
    if (!report?.text) return;
    const blob = new Blob([report.text], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${sessionId ?? "bugfound"}-report.md`;
    link.click();
    URL.revokeObjectURL(url);
  };

  if (!open) return null;

  const isLocked = profile?.scopeStatus === "locked";
  const inScopeCount = parseLines(inScopeText).length;
  const outOfScopeCount = parseLines(outOfScopeText).length;
  const allowedMethodCount = allowedMethods.length;
  const maxRpsValue = Math.max(1, Math.min(30, Number(maxRps) || 5));
  const displayName = programName.trim() || "Untitled engagement";
  const displayTarget =
    programUrl.trim() ||
    (sessionId ? `Session ${sessionId.slice(0, 8)}` : "No session yet — save or chat to start");

  return (
    <>
      <div
        className="workspace-drawer-backdrop"
        aria-hidden="true"
        onClick={onClose}
      />
      <aside
        ref={drawerRef}
        className="workspace-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="workspace-drawer-title"
        tabIndex={-1}
      >
        <header className="workspace-drawer-hero">
          <div className="drawer-hero-top">
            <div className="drawer-hero-heading">
              <span className="drawer-hero-eyebrow">Engagement workspace</span>
              <h2 id="workspace-drawer-title">{displayName}</h2>
              <span className="drawer-hero-target mono" title={displayTarget}>
                {displayTarget}
              </span>
            </div>
            <button
              type="button"
              className="icon-button ghost"
              aria-label="Close drawer"
              title="Close (Esc)"
              onClick={onClose}
            >
              <Icon name="close" size={16} />
            </button>
          </div>

          <div className="drawer-hero-badges">
            <span className={`drawer-status-badge${isLocked ? " is-locked" : ""}`}>
              <Icon name={isLocked ? "lock" : "unlock"} size={11} />
              {isLocked ? "Scope locked" : "Scope unlocked"}
            </span>
            <span className="drawer-hero-badge mono">{profile?.tlpLabel ?? "TLP:RED"}</span>
            <span className="drawer-hero-badge mono">{phase}</span>
            {outOfScopeCount > 0 && (
              <span className="drawer-hero-badge mono">{outOfScopeCount} excluded</span>
            )}
          </div>

          <div className="drawer-metrics" role="group" aria-label="Engagement summary">
            <button
              type="button"
              className={`drawer-metric${tab === "scope" ? " is-active" : ""}`}
              aria-current={tab === "scope" ? "page" : undefined}
              onClick={() => onTabChange("scope")}
              title="Open Scope & ROE"
            >
              <span className="drawer-metric-value tabular">{inScopeCount}</span>
              <span className="drawer-metric-label">In-scope</span>
            </button>
            <button
              type="button"
              className={`drawer-metric${tab === "evidence" ? " is-active" : ""}`}
              aria-current={tab === "evidence" ? "page" : undefined}
              onClick={() => onTabChange("evidence")}
              title="Open Evidence"
            >
              <span className="drawer-metric-value tabular">{evidence.length}</span>
              <span className="drawer-metric-label">Evidence</span>
            </button>
            <button
              type="button"
              className={`drawer-metric${tab === "report" ? " is-active" : ""}`}
              aria-current={tab === "report" ? "page" : undefined}
              onClick={() => onTabChange("report")}
              title="Open Report"
            >
              <span className="drawer-metric-value tabular">{findings.length}</span>
              <span className="drawer-metric-label">Findings</span>
            </button>
            <div
              className="drawer-metric is-static"
              title={`Rate limit ${maxRpsValue} requests per second · ${allowedMethodCount} allowed HTTP methods`}
            >
              <span className="drawer-metric-value tabular">
                {maxRpsValue}
                <span className="drawer-metric-unit"> RPS</span>
              </span>
              <span className="drawer-metric-label">{allowedMethodCount} methods</span>
            </div>
          </div>
        </header>

        <div className="workspace-drawer-tabs" role="tablist" aria-label="Workspace panels">
          <button
            ref={(node) => { tabRefs.current[0] = node; }}
            id="drawer-tab-scope"
            type="button"
            role="tab"
            aria-selected={tab === "scope"}
            aria-controls="drawer-panel"
            tabIndex={tab === "scope" ? 0 : -1}
            className={`drawer-tab-btn${tab === "scope" ? " is-active" : ""}`}
            onClick={() => onTabChange("scope")}
            onKeyDown={(event) => handleTabKey(event, 0)}
          >
            <Icon name={isLocked ? "lock" : "unlock"} size={13} />
            <span>Scope & ROE</span>
          </button>
          <button
            ref={(node) => { tabRefs.current[1] = node; }}
            id="drawer-tab-evidence"
            type="button"
            role="tab"
            aria-selected={tab === "evidence"}
            aria-controls="drawer-panel"
            tabIndex={tab === "evidence" ? 0 : -1}
            className={`drawer-tab-btn${tab === "evidence" ? " is-active" : ""}`}
            onClick={() => onTabChange("evidence")}
            onKeyDown={(event) => handleTabKey(event, 1)}
          >
            <Icon name="diff" size={13} />
            <span>Evidence</span>
          </button>
          <button
            ref={(node) => { tabRefs.current[2] = node; }}
            id="drawer-tab-report"
            type="button"
            role="tab"
            aria-selected={tab === "report"}
            aria-controls="drawer-panel"
            tabIndex={tab === "report" ? 0 : -1}
            className={`drawer-tab-btn${tab === "report" ? " is-active" : ""}`}
            onClick={() => onTabChange("report")}
            onKeyDown={(event) => handleTabKey(event, 2)}
          >
            <Icon name="fileText" size={13} />
            <span>Report</span>
          </button>
        </div>

        <div
          className="workspace-drawer-body"
          id="drawer-panel"
          role="tabpanel"
          aria-labelledby={`drawer-tab-${tab}`}
          tabIndex={0}
        >
          {tab === "scope" && (
            <div className="drawer-section-stack">
              <section className="drawer-section">
                <div className="drawer-section-head">
                  <h3>Engagement brief</h3>
                  <span className={`scope-state-label${isLocked ? " is-locked" : ""}`}>
                    {isLocked ? "Locked" : "Unlocked"}
                  </span>
                </div>
                <span className="form-status">
                  {isLocked
                    ? "Chat tools and HTTP replay follow this locked scope, method allowlist, rate limit, and write opt-in."
                    : "Chat network tools stay fail-closed until you lock Scope & ROE here or approve session_scope in chat."}
                </span>

                <details className="drawer-disclosure">
                  <summary>Import from public brief or pasted text</summary>
                  <div className="drawer-import-row">
                    <input
                      value={importUrl}
                      onChange={(event) => setImportUrl(event.target.value)}
                      placeholder="https://security.cake.com/"
                      aria-label="Public program URL"
                      spellCheck={false}
                    />
                    <button
                      type="button"
                      className="button small"
                      onClick={() => void handleImportBrief()}
                      disabled={importing}
                    >
                      <Icon name="globe" size={13} />
                      <span>{importing ? "Importing…" : "Import Brief"}</span>
                    </button>
                  </div>
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => setShowPasteBrief((v) => !v)}
                  >
                    {showPasteBrief ? "Hide brief text" : "Paste brief text"}
                  </button>
                  {showPasteBrief && (
                    <textarea
                      className="settings-textarea"
                      rows={4}
                      value={importText}
                      onChange={(event) => setImportText(event.target.value)}
                      placeholder="Paste scope list, exclusions, rate limits, or ROE notes…"
                    />
                  )}
                  {importStatus && (
                    <span className={`form-status ${importStatus.tone}`}>
                      {importStatus.text}
                    </span>
                  )}
                </details>

                <div className="settings-grid-2">
                  <label className="field">
                    <span className="field-sublabel">Program name</span>
                    <input
                      value={programName}
                      onChange={(event) => setProgramName(event.target.value)}
                      placeholder="CAKE.com Bug Bounty"
                    />
                  </label>
                  <label className="field">
                    <span className="field-sublabel">Program URL</span>
                    <input
                      value={programUrl}
                      onChange={(event) => setProgramUrl(event.target.value)}
                      placeholder="https://hackerone.com/program"
                      spellCheck={false}
                    />
                  </label>
                </div>

                <div className="settings-grid-2">
                  <label className="field">
                    <span className="field-sublabel">TLP classification</span>
                    <select
                      aria-label="TLP classification"
                      value={tlpLabel}
                      onChange={(event) => setTlpLabel(event.target.value)}
                    >
                      <option value="TLP:RED">TLP:RED (Private only)</option>
                      <option value="TLP:AMBER">TLP:AMBER (Limited)</option>
                      <option value="TLP:GREEN">TLP:GREEN (Community)</option>
                    </select>
                  </label>
                  <label className="field">
                    <span className="field-sublabel">Engagement phase</span>
                    <select
                      aria-label="Engagement phase"
                      value={phase}
                      onChange={(event) => setPhase(event.target.value as HarnessPhase)}
                    >
                      {PHASE_OPTIONS.map((option) => (
                        <option key={option.value} value={option.value}>
                          {option.label}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>

                <div className="drawer-subhead">
                  <span>Scope boundaries</span>
                  <span className="mono tabular">
                    {inScopeCount} in · {outOfScopeCount} out
                  </span>
                </div>

                <label className="field">
                  <span className="field-sublabel">In-scope targets (one per line)</span>
                  <textarea
                    className="settings-textarea mono"
                    rows={4}
                    value={inScopeText}
                    onChange={(event) => setInScopeText(event.target.value)}
                    placeholder={"*.clockify.me\n*.plaky.com\n*.pumble.com\n*.cake.com"}
                    spellCheck={false}
                  />
                </label>

                <label className="field">
                  <span className="field-sublabel">Out-of-scope exclusions (exclusion wins)</span>
                  <textarea
                    className="settings-textarea mono"
                    rows={3}
                    value={outOfScopeText}
                    onChange={(event) => setOutOfScopeText(event.target.value)}
                    placeholder={"third-party SaaS integrations\nDoS / volumetric flooding"}
                    spellCheck={false}
                  />
                </label>
              </section>

              <section className="drawer-section">
                <div className="drawer-section-head">
                  <h3>Rules of engagement</h3>
                  <span className="mono muted">
                    {allowedMethodCount} methods · {maxRpsValue} RPS
                  </span>
                </div>

                <div className="field">
                  <span className="field-sublabel">Allowed HTTP methods</span>
                  <div className="method-toggle-row" role="group" aria-label="Allowed HTTP methods">
                    {ALL_METHODS.map((method) => {
                      const active = allowedMethods.includes(method);
                      return (
                        <button
                          key={method}
                          type="button"
                          className={`method-toggle-btn mono${active ? " is-active" : ""}`}
                          onClick={() => toggleMethod(method)}
                          aria-pressed={active}
                        >
                          {method}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <label className="field">
                  <span className="field-sublabel">Max RPS (1–30)</span>
                  <input
                    type="number"
                    min={1}
                    max={30}
                    value={maxRps}
                    onChange={(event) => setMaxRps(event.target.value)}
                    className="mono tabular"
                  />
                </label>

                <label className="drawer-checkbox-row">
                  <input
                    type="checkbox"
                    checked={allowNetworkWrite}
                    onChange={(event) => setAllowNetworkWrite(event.target.checked)}
                  />
                  <span>
                    Allow state-mutating HTTP requests (POST/PUT/PATCH/DELETE) inside locked scope
                  </span>
                </label>

                <label className="field">
                  <span className="field-sublabel">Rules of engagement & reporting notes</span>
                  <textarea
                    className="settings-textarea"
                    rows={3}
                    value={roeNotes}
                    onChange={(event) => setRoeNotes(event.target.value)}
                    placeholder="Private disclosure requirements, test account guidance, rate limits…"
                  />
                </label>
              </section>

              <div className="drawer-save-bar">
                {isScopeDirty && (
                  <span className="form-status warn">
                    Unsaved draft — kept per session until saved or discarded.
                  </span>
                )}
                {scopeFeedback && (
                  <span className={`form-status ${scopeFeedback.tone}`}>
                    {scopeFeedback.text}
                  </span>
                )}
                <div className="drawer-action-bar">
                  {isScopeDirty && (
                    <button type="button" className="button small" onClick={handleDiscardDraft}>
                      <span>Discard</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="button small"
                    onClick={() => void handleSaveScope()}
                    disabled={savingScope || lockingScope || !isScopeDirty}
                  >
                    <span>{savingScope ? "Saving…" : "Save draft"}</span>
                  </button>
                  <button
                    type="button"
                    className={`button small${isLocked ? "" : " primary"}`}
                    onClick={() => void handleToggleScopeLock()}
                    disabled={lockingScope || savingScope}
                  >
                    <Icon name={isLocked ? "unlock" : "lock"} size={13} />
                    <span>
                      {lockingScope
                        ? "Updating…"
                        : isLocked
                          ? "Unlock Scope"
                          : "Lock Scope"}
                    </span>
                  </button>
                </div>
              </div>
            </div>
          )}

          {tab === "evidence" && (
            <div className="drawer-section-stack">
              <section className="drawer-section">
                <div className="drawer-section-head">
                  <h3>Scoped HTTP Replay</h3>
                  <span className="mono muted">
                    {isLocked ? `Max ${profile?.maxRps ?? 5} RPS` : "Lock scope to replay"}
                  </span>
                </div>

                <div className="replay-url-row">
                  <select
                    aria-label="Replay HTTP method"
                    className="mono replay-method-select"
                    value={replayMethod}
                    onChange={(event) => setReplayMethod(event.target.value)}
                  >
                    {(profile?.allowedMethods?.length ? profile.allowedMethods : ["GET", "HEAD", "OPTIONS"]).map(
                      (m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ),
                    )}
                  </select>
                  <input
                    className="mono"
                    value={replayUrl}
                    onChange={(event) => setReplayUrl(event.target.value)}
                    placeholder="https://app.target.example/api/v1/resource"
                    aria-label="Replay target URL"
                    spellCheck={false}
                  />
                </div>

                <label className="field">
                  <span className="field-sublabel">Headers (Key: Value per line)</span>
                  <textarea
                    className="settings-textarea mono"
                    rows={2}
                    value={replayHeaders}
                    onChange={(event) => setReplayHeaders(event.target.value)}
                    spellCheck={false}
                  />
                </label>

                {replayMethod !== "GET" && replayMethod !== "HEAD" && (
                  <label className="field">
                    <span className="field-sublabel">Request Body</span>
                    <textarea
                      className="settings-textarea mono"
                      rows={2}
                      value={replayBody}
                      onChange={(event) => setReplayBody(event.target.value)}
                      spellCheck={false}
                    />
                  </label>
                )}

                {replayError && (
                  <span className="form-status err">
                    <Icon name="alert" size={13} /> {replayError}
                  </span>
                )}

                <div className="drawer-action-bar">
                  <span className="muted mono" style={{ fontSize: "var(--text-xs)" }}>
                    {selectedCapture
                      ? `Diff baseline: ${selectedCapture.id}`
                      : "New baseline capture"}
                  </span>
                  <button
                    type="button"
                    className="button small primary"
                    onClick={() => void handleRunReplay()}
                    disabled={replaying || !sessionId || !replayUrl.trim() || !isLocked}
                    title={isLocked ? undefined : "Lock Scope & ROE before replaying"}
                  >
                    <Icon name="play" size={13} />
                    <span>{replaying ? "Replaying…" : "Run Scoped Replay"}</span>
                  </button>
                </div>
              </section>

              {activeDiff && (
                <section className="drawer-section">
                  <div className="drawer-section-head">
                    <h3>Baseline vs Replay Diff</h3>
                    <span className="mono tabular muted">
                      {activeDiff.statusA ?? "?"} → {activeDiff.statusB ?? "?"} ·{" "}
                      {activeDiff.lengthDelta >= 0 ? `+${activeDiff.lengthDelta}` : activeDiff.lengthDelta}B
                    </span>
                  </div>
                  {activeDiff.signals.length > 0 && (
                    <ul className="diff-signals-list">
                      {activeDiff.signals.map((sig, i) => (
                        <li key={i}>{sig}</li>
                      ))}
                    </ul>
                  )}
                  {(activeDiff.removedLines.length > 0 || activeDiff.addedLines.length > 0) && (
                    <div className="diff-code-box mono">
                      {activeDiff.removedLines.map((line, i) => (
                        <div className="diff-line is-removed" key={`r-${i}`}>
                          - {line}
                        </div>
                      ))}
                      {activeDiff.addedLines.map((line, i) => (
                        <div className="diff-line is-added" key={`a-${i}`}>
                          + {line}
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              )}

              <section className="drawer-section">
                <div className="drawer-section-head">
                  <h3>Evidence Vault ({evidence.length})</h3>
                  <span className="muted mono">SHA-256 · Redacted</span>
                </div>

                {evidence.length === 0 ? (
                  <p className="drawer-empty">
                    No authoritative HTTP captures yet. Lock session scope and run a check or scoped replay to populate the Evidence Vault.
                  </p>
                ) : (
                  <>
                    <div className="evidence-list">
                      {evidence.map((cap) => {
                        const active = selectedCapture?.id === cap.id;
                        return (
                          <button
                            key={cap.id}
                            type="button"
                            className={`evidence-row${active ? " is-active" : ""}`}
                            onClick={() => setSelectedCaptureId(cap.id)}
                          >
                            <span className="evidence-row-top">
                              <span className="mono evidence-method">{cap.method}</span>
                              <span className={`mono tabular evidence-status ${statusTone(cap.statusCode)}`}>
                                {cap.statusCode}
                              </span>
                              <span className="evidence-url mono" title={cap.url}>
                                {cap.url}
                              </span>
                            </span>
                            <span className="evidence-row-meta mono tabular">
                              {cap.sourceTool} · {cap.latencyMs}ms · {cap.sha256Digest.slice(0, 10)}
                              {cap.findingId ? ` · ${cap.findingId}` : ""}
                            </span>
                          </button>
                        );
                      })}
                    </div>

                    {selectedCapture && (
                      <div className="evidence-detail">
                        <div className="evidence-detail-meta mono tabular">
                          <span>ID: {selectedCapture.id}</span>
                          <span>SHA-256: {selectedCapture.sha256Digest.slice(0, 16)}…</span>
                        </div>
                        {findings.length > 0 && (
                          <div className="evidence-bind-row">
                            <select
                              aria-label="Bind capture to finding"
                              value={bindingFindingId}
                              onChange={(event) => setBindingFindingId(event.target.value)}
                            >
                              {findings.map((f) => (
                                <option key={f.id} value={f.id}>
                                  {f.id} — {f.title}
                                </option>
                              ))}
                            </select>
                            <button
                              type="button"
                              className="button small"
                              onClick={() => void handleBindFinding()}
                            >
                              Attach
                            </button>
                          </div>
                        )}
                        {bindFeedback && <span className="form-status ok">{bindFeedback}</span>}
                        <div className="evidence-code-block">
                          <span className="field-sublabel">Request (redacted)</span>
                          <pre className="mono">{selectedCapture.requestRedacted}</pre>
                        </div>
                        <div className="evidence-code-block">
                          <span className="field-sublabel">Response (redacted)</span>
                          <pre className="mono">{selectedCapture.responseRedacted}</pre>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </section>
            </div>
          )}

          {tab === "report" && (
            <div className="drawer-section-stack">
              <section className="drawer-section">
                <div className="drawer-section-head">
                  <h3>Findings ({findings.length})</h3>
                  <span className="mono muted">{profile?.tlpLabel ?? "TLP:RED"}</span>
                </div>
                {findings.length === 0 ? (
                  <p className="drawer-empty">
                    No verified findings recorded in this session yet.
                  </p>
                ) : (
                  <div className="drawer-findings-list">
                    {findings.map((finding) => (
                      <button
                        key={finding.id}
                        type="button"
                        className="drawer-finding-row"
                        onClick={() => onSelectFinding(finding)}
                      >
                        <div className="drawer-finding-top">
                          <span className="drawer-finding-title">{finding.title}</span>
                          <span className={`severity-text sev-${finding.severity.toLowerCase()}`}>
                            {finding.severity}
                          </span>
                        </div>
                        <span className="drawer-finding-meta mono">
                          {finding.id} · {finding.status} · {finding.verdict} · {finding.tlpLabel}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </section>

              <section className="drawer-section">
                <div className="drawer-section-head">
                  <h3>Markdown Report</h3>
                  <div className="drawer-inline-actions">
                    <button
                      type="button"
                      className="button small"
                      onClick={() => void handleCopyReport()}
                      disabled={!report?.text}
                    >
                      <Icon name={copiedReport ? "check" : "copy"} size={13} />
                      <span>{copiedReport ? "Copied" : "Copy"}</span>
                    </button>
                    <button
                      type="button"
                      className="button small"
                      onClick={handleDownloadReport}
                      disabled={!report?.text}
                    >
                      <Icon name="download" size={13} />
                      <span>Download .md</span>
                    </button>
                  </div>
                </div>
                {reportLoading ? (
                  <p className="drawer-empty">Building session report…</p>
                ) : reportError ? (
                  <span className="form-status err">{reportError}</span>
                ) : report ? (
                  <pre className="drawer-report-preview mono">{report.text}</pre>
                ) : (
                  <p className="drawer-empty">
                    Lock session scope or record an Evidence Vault capture to generate a private TLP-marked Markdown report.
                  </p>
                )}
              </section>

              <section className="drawer-section">
                <div className="drawer-section-head">
                  <h3>Audit Trail ({auditList.length})</h3>
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => setShowAudit((v) => !v)}
                  >
                    {showAudit ? "Hide" : "Show"}
                  </button>
                </div>
                {showAudit && (
                  auditList.length === 0 ? (
                    <p className="drawer-empty">No audit events recorded yet.</p>
                  ) : (
                    <div className="audit-list">
                      {auditList.map((evt, index) => (
                        <div className="audit-row mono" key={`${evt.stepId}-${index}`}>
                          <span>{evt.kind}</span>
                          <span className="muted">
                            {evt.actor} · {evt.stepId}
                          </span>
                        </div>
                      ))}
                    </div>
                  )
                )}
              </section>
            </div>
          )}
        </div>
      </aside>
    </>
  );
}
