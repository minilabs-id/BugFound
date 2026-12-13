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
  type ProviderSaveInput,
  type ProviderView,
  type ReplayRequestInput,
  type ReplayResultView,
  type ReportView,
  type RuntimeEvent,
  type RuntimeStatus,
  type SessionProfile,
  type SessionProfilePatch,
  type TimelineItem,
} from "./types";
import type { ModelsListOptions } from "./providerDiscovery";

/**
 * The webview's only door to Rust. This build is desktop-only: every call
 * crosses the Tauri IPC boundary into the audited Rust backend.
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
  return call<AppSnapshot>("app_ready");
}

export function sessionsList(): Promise<AppSnapshot["sessions"]> {
  return call<AppSnapshot["sessions"]>("sessions_list");
}

export function sessionCreate(): Promise<string> {
  return call<string>("session_create");
}

export function sessionDelete(sessionId: string): Promise<void> {
  return call<void>("session_delete", { session: sessionId });
}

export function sessionHistory(sessionId: string): Promise<TimelineItem[]> {
  return call<TimelineItem[]>("session_history", { sessionId });
}

export function budgetStatus(session: string): Promise<BudgetStatus> {
  return call<BudgetStatus>("budget_status", { session });
}

/** Approval policy for the current and following turns: ask | full_auto. */
export function modeSet(mode: string): Promise<string> {
  return call<string>("mode_set", { mode });
}

/** Default model used by new turns, selected from the control row. */
export function modelSet(model: string): Promise<string> {
  return call<string>("model_set", { model });
}

export function approvalsList(sessionId: string): Promise<ApprovalSummary[]> {
  return call<ApprovalSummary[]>("approvals_list", { sessionId });
}

export function findingsList(sessionId: string): Promise<FindingSummary[]> {
  return call<FindingSummary[]>("findings_list", { sessionId });
}

export function investigationView(engagementId: string): Promise<InvestigationView | null> {
  return call<InvestigationView | null>("investigation_view", { engagementId });
}

export function auditEvents(engagementId: string, limit = 50): Promise<AuditEventView[]> {
  // `limit` is required by the command; clamp to the same window the backend
  // accepts so a caller can never send 0 or an absurd page size.
  const safeLimit = Number.isFinite(limit) ? Math.min(Math.max(Math.floor(limit), 1), 500) : 50;
  return call<AuditEventView[]>("audit_events", { engagementId, limit: safeLimit });
}

export function reportRead(engagementId: string): Promise<ReportView> {
  return call<ReportView>("report_read", { engagementId });
}

export function runtimeStatus(): Promise<RuntimeStatus> {
  return call<RuntimeStatus>("runtime_status");
}

export function pendingApprovals(): Promise<ApprovalSummary[]> {
  return call<ApprovalSummary[]>("pending_approvals");
}

/** Models advertised by the configured (or draft) provider, for the Settings picker. */
export function modelsList(options?: ModelsListOptions): Promise<string[]> {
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
  return call<void>("settings_save", {
    baseUrl,
    apiKey,
    defaultModel,
  });
}

export async function settingsSaveExtended(update: ExtendedSettingsUpdate): Promise<void> {
  return call<void>("settings_save_extended", { update });
}

export function providersList(): Promise<ProviderView[]> {
  return call<ProviderView[]>("providers_list");
}

export function providerSave(input: ProviderSaveInput): Promise<ProviderView> {
  return call<ProviderView>("provider_save", { input });
}

export function providerDelete(id: string): Promise<void> {
  return call<void>("provider_delete", { id });
}

export function providerActivate(id: string): Promise<ProviderView> {
  return call<ProviderView>("provider_activate", { id });
}

export function engagementStart(
  url: string,
  cwd: string,
  onEvent: (event: RuntimeEvent) => void,
): Promise<void> {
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
  return call<void>("runtime_chat", { text, channel: runtimeChannel(onEvent) });
}

export function runtimeChatSend(
  session: string,
  text: string,
  cwd: string,
  onEvent: (event: RuntimeEvent) => void,
): Promise<void> {
  return call<void>("runtime_chat_send", {
    session,
    text,
    cwd,
    channel: runtimeChannel(onEvent),
  });
}

export function runtimeSteer(session: string, text: string): Promise<void> {
  return call<void>("runtime_steer", { session, text });
}

export function runtimeStop(session: string): Promise<void> {
  return call<void>("runtime_stop", { session });
}

export function runtimeDecide(
  session: string,
  decision: string,
  onEvent: (event: RuntimeEvent) => void,
  approvalId?: string,
): Promise<void> {
  return call<void>("runtime_decide", {
    session,
    decision,
    channel: runtimeChannel(onEvent),
    ...(approvalId ? { approvalId } : {}),
  });
}

export function sessionProfileGet(sessionId: string): Promise<SessionProfile> {
  return call<SessionProfile>("session_profile_get", { sessionId });
}

export function sessionProfileSave(
  sessionId: string,
  patch: SessionProfilePatch,
): Promise<SessionProfile> {
  return call<SessionProfile>("session_profile_save", { sessionId, patch });
}

export function sessionScopeLock(
  sessionId: string,
  locked: boolean,
): Promise<SessionProfile> {
  return call<SessionProfile>("session_scope_lock", { sessionId, locked });
}

export function sessionHarnessControl(
  sessionId: string,
  action: HarnessControlAction,
  phase?: HarnessPhase,
): Promise<SessionProfile> {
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
  return call<BriefImportResult>("session_import_brief", { sessionId, input });
}

export function evidenceList(sessionId: string, limit = 50): Promise<EvidenceCapture[]> {
  return call<EvidenceCapture[]>("evidence_list", { sessionId, limit });
}

export function evidenceDiffsList(sessionId: string, limit = 30): Promise<EvidenceDiff[]> {
  return call<EvidenceDiff[]>("evidence_diffs_list", { sessionId, limit });
}

export function evidenceReplay(
  sessionId: string,
  req: ReplayRequestInput,
): Promise<ReplayResultView> {
  return call<ReplayResultView>("evidence_replay", { sessionId, req });
}

export function evidenceBindFinding(
  sessionId: string,
  captureId: string,
  findingId: string,
): Promise<void> {
  return call<void>("evidence_bind_finding", { sessionId, captureId, findingId });
}
