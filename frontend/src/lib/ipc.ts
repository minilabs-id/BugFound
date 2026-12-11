import { Channel, invoke } from "@tauri-apps/api/core";
import {
  isAppError,
  type AppSnapshot,
  type ApprovalSummary,
  type AuditEventView,
  type BriefImportInput,
  type BriefImportResult,
  type BudgetStatus,
  type EvidenceCapture,
  type EvidenceDiff,
  type ExtendedSettingsUpdate,
  type FindingSummary,
  type HarnessControlAction,
  type HarnessPhase,
  type InvestigationView,
  type ReplayRequestInput,
  type ReplayResultView,
  type ReportView,
  type RuntimeEvent,
  type RuntimeStatus,
  type SessionProfile,
  type SessionProfilePatch,
  type TimelineItem,
} from "./types";
import { webRuntime } from "./webRuntime";
import type { ModelsListOptions } from "./providerDiscovery";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/**
 * The webview's only door to Rust (with an in-memory web runtime fallback when
 * opened outside the Tauri desktop shell, such as in a browser preview).
 */
async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args);
  } catch (error) {
    if (isAppError(error)) {
      throw new Error(error.message);
    }
    throw new Error(String(error));
  }
}

export function appReady(): Promise<AppSnapshot> {
  if (!isTauriRuntime()) return webRuntime.appReady();
  return call<AppSnapshot>("app_ready");
}

export function sessionsList(): Promise<AppSnapshot["sessions"]> {
  if (!isTauriRuntime()) return webRuntime.sessionsList();
  return call<AppSnapshot["sessions"]>("sessions_list");
}

export function sessionCreate(): Promise<string> {
  if (!isTauriRuntime()) return webRuntime.sessionCreate();
  return call<string>("session_create");
}

export function sessionDelete(sessionId: string): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.sessionDelete(sessionId);
  return call<void>("session_delete", { session: sessionId });
}

export function sessionHistory(sessionId: string): Promise<TimelineItem[]> {
  if (!isTauriRuntime()) return webRuntime.sessionHistory(sessionId);
  return call<TimelineItem[]>("session_history", { sessionId });
}

export function budgetStatus(session: string): Promise<BudgetStatus> {
  if (!isTauriRuntime()) return webRuntime.budgetStatus(session);
  return call<BudgetStatus>("budget_status", { session });
}

/** Approval policy for the current and following turns: ask | full_auto. */
export function modeSet(mode: string): Promise<string> {
  if (!isTauriRuntime()) return webRuntime.modeSet(mode);
  return call<string>("mode_set", { mode });
}

/** Default model used by new turns, selected from the control row. */
export function modelSet(model: string): Promise<string> {
  if (!isTauriRuntime()) return webRuntime.modelSet(model);
  return call<string>("model_set", { model });
}

export function approvalsList(sessionId: string): Promise<ApprovalSummary[]> {
  if (!isTauriRuntime()) return webRuntime.approvalsList(sessionId);
  return call<ApprovalSummary[]>("approvals_list", { sessionId });
}

export function findingsList(sessionId: string): Promise<FindingSummary[]> {
  if (!isTauriRuntime()) return webRuntime.findingsList(sessionId);
  return call<FindingSummary[]>("findings_list", { sessionId });
}

export function investigationView(engagementId: string): Promise<InvestigationView | null> {
  if (!isTauriRuntime()) return webRuntime.investigationView(engagementId);
  return call<InvestigationView | null>("investigation_view", { engagementId });
}

export function auditEvents(engagementId: string, limit = 50): Promise<AuditEventView[]> {
  if (!isTauriRuntime()) return webRuntime.auditEvents(engagementId, limit);
  return call<AuditEventView[]>("audit_events", { engagementId, limit });
}

export function reportRead(engagementId: string): Promise<ReportView> {
  if (!isTauriRuntime()) return webRuntime.reportRead(engagementId);
  return call<ReportView>("report_read", { engagementId });
}

export function runtimeStatus(): Promise<RuntimeStatus> {
  if (!isTauriRuntime()) return webRuntime.runtimeStatus();
  return call<RuntimeStatus>("runtime_status");
}

export function pendingApprovals(): Promise<ApprovalSummary[]> {
  if (!isTauriRuntime()) return webRuntime.pendingApprovals();
  return call<ApprovalSummary[]>("pending_approvals");
}

/** Models advertised by the configured (or draft) provider, for the Settings picker. */
export function modelsList(options?: ModelsListOptions): Promise<string[]> {
  if (!isTauriRuntime()) return webRuntime.modelsList(options);
  const args: Record<string, unknown> = {};
  if (options?.baseUrl !== undefined) {
    args.baseUrl = options.baseUrl;
  }
  if (options?.apiKey !== undefined) {
    args.apiKey = options.apiKey;
  }
  return call<string[]>("models_list", Object.keys(args).length > 0 ? args : undefined);
}

/** Save LLM endpoint/key from Settings. The key is never echoed back. */
export function settingsSave(
  baseUrl: string,
  apiKey: string,
  defaultModel: string | null,
): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.settingsSave(baseUrl, apiKey, defaultModel);
  return call<void>("settings_save", {
    baseUrl,
    apiKey,
    defaultModel,
  });
}

export async function settingsSaveExtended(update: ExtendedSettingsUpdate): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.settingsSaveExtended(update);
  await settingsSave(update.baseUrl, update.apiKey, update.defaultModel);
  await modeSet(update.mode);
}

export function engagementStart(
  url: string,
  cwd: string,
  onEvent: (event: RuntimeEvent) => void,
): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.engagementStart(url, cwd, onEvent);
  return call<void>("engagement_start", {
    url,
    cwd,
    channel: runtimeChannel(onEvent),
  });
}

function runtimeChannel(onEvent: (event: RuntimeEvent) => void): Channel<RuntimeEvent> {
  const channel = new Channel<RuntimeEvent>();
  channel.onmessage = onEvent;
  return channel;
}

export function runtimeChat(text: string, onEvent: (event: RuntimeEvent) => void): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.runtimeChat(text, onEvent);
  return call<void>("runtime_chat", { text, channel: runtimeChannel(onEvent) });
}

export function runtimeChatSend(
  session: string,
  text: string,
  cwd: string,
  onEvent: (event: RuntimeEvent) => void,
): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.runtimeChatSend(session, text, cwd, onEvent);
  return call<void>("runtime_chat_send", {
    session,
    text,
    cwd,
    channel: runtimeChannel(onEvent),
  });
}

export function runtimeSteer(session: string, text: string): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.runtimeSteer(session, text);
  return call<void>("runtime_steer", { session, text });
}

export function runtimeStop(session: string): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.runtimeStop(session);
  return call<void>("runtime_stop", { session });
}

export function runtimeDecide(
  session: string,
  decision: string,
  onEvent: (event: RuntimeEvent) => void,
  approvalId?: string,
): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.runtimeDecide(session, decision, onEvent, approvalId);
  return call<void>("runtime_decide", {
    session,
    decision,
    channel: runtimeChannel(onEvent),
    ...(approvalId ? { approvalId } : {}),
  });
}

export function sessionProfileGet(sessionId: string): Promise<SessionProfile> {
  if (!isTauriRuntime()) return webRuntime.sessionProfileGet(sessionId);
  return call<SessionProfile>("session_profile_get", { sessionId });
}

export function sessionProfileSave(
  sessionId: string,
  patch: SessionProfilePatch,
): Promise<SessionProfile> {
  if (!isTauriRuntime()) return webRuntime.sessionProfileSave(sessionId, patch);
  return call<SessionProfile>("session_profile_save", { sessionId, patch });
}

export function sessionScopeLock(
  sessionId: string,
  locked: boolean,
): Promise<SessionProfile> {
  if (!isTauriRuntime()) return webRuntime.sessionScopeLock(sessionId, locked);
  return call<SessionProfile>("session_scope_lock", { sessionId, locked });
}

export function sessionHarnessControl(
  sessionId: string,
  action: HarnessControlAction,
  phase?: HarnessPhase,
): Promise<SessionProfile> {
  if (!isTauriRuntime()) return webRuntime.sessionHarnessControl(sessionId, action, phase);
  return call<SessionProfile>("session_harness_control", {
    sessionId,
    action,
    ...(phase ? { phase } : {}),
  });
}

export function sessionImportBrief(
  sessionId: string,
  input: BriefImportInput,
): Promise<BriefImportResult> {
  if (!isTauriRuntime()) return webRuntime.sessionImportBrief(sessionId, input);
  return call<BriefImportResult>("session_import_brief", { sessionId, input });
}

export function evidenceList(sessionId: string, limit = 50): Promise<EvidenceCapture[]> {
  if (!isTauriRuntime()) return webRuntime.evidenceList(sessionId, limit);
  return call<EvidenceCapture[]>("evidence_list", { sessionId, limit });
}

export function evidenceDiffsList(sessionId: string, limit = 30): Promise<EvidenceDiff[]> {
  if (!isTauriRuntime()) return webRuntime.evidenceDiffsList(sessionId, limit);
  return call<EvidenceDiff[]>("evidence_diffs_list", { sessionId, limit });
}

export function evidenceReplay(
  sessionId: string,
  req: ReplayRequestInput,
): Promise<ReplayResultView> {
  if (!isTauriRuntime()) return webRuntime.evidenceReplay(sessionId, req);
  return call<ReplayResultView>("evidence_replay", { sessionId, req });
}

export function evidenceBindFinding(
  sessionId: string,
  captureId: string,
  findingId: string,
): Promise<void> {
  if (!isTauriRuntime()) return webRuntime.evidenceBindFinding(sessionId, captureId, findingId);
  return call<void>("evidence_bind_finding", { sessionId, captureId, findingId });
}
