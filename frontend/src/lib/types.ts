/** Mirrors `bugfound-desktop-core::dto`. Never add a secret field here. */

export interface BudgetSnapshot {
  maxSteps: number;
  maxToolCalls: number;
  maxNetworkCalls: number;
  requestsPerMinute: number;
  maxTokens: number;
}

export interface ScopeSettings {
  inScope: string[];
  outOfScope: string[];
  notes: string;
}

export interface NetworkSettings {
  allowProxy: boolean;
  proxyUrl: string;
  allowNetworkWrite: boolean;
  allowIntrusive: boolean;
}

export interface ExternalToolsSettings {
  enabled: boolean;
  autoDetect: boolean;
  browserAdapter: "chrome_mcp" | "playwright" | "disabled";
}

export interface ProviderView {
  id: string;
  label: string;
  baseUrl: string;
  active: boolean;
  /** `env` | `literal` | `missing` — never the key itself. */
  apiKeySource: string;
  /** Only `env:VAR`; empty for a literal key. Never a secret. */
  apiKeyHint: string;
}

export interface ProviderSaveInput {
  /** Empty creates a new provider (id derived from the label). */
  id?: string | null;
  label: string;
  baseUrl: string;
  /** Empty keeps the stored key for an existing provider. */
  apiKey?: string | null;
  /** Mirror this provider into the active LLM endpoint after saving. */
  activate?: boolean;
}

export interface ExtendedSettingsUpdate {
  workspace: string;
  retentionDays: number;
  baseUrl: string;
  apiKey: string;
  defaultModel: string | null;
  timeoutMs: number;
  mode: string;
  llmPlanning: boolean;
  budgets: BudgetSnapshot;
  scope?: ScopeSettings;
  network: NetworkSettings;
  externalTools: ExternalToolsSettings;
}

export interface SettingsSnapshot {
  mode: string;
  workspace: string;
  /** Non-secret endpoint, used to prefill Settings. */
  baseUrl: string;
  baseUrlConfigured: boolean;
  /** `env` | `literal` | `missing` — never the value. */
  apiKeySource: string;
  /** Only `env:VAR`; empty for a literal key. Never a secret. */
  apiKeyHint: string;
  defaultModel: string | null;
  storagePath: string;
  budgets: BudgetSnapshot;
  timeoutMs?: number;
  retentionDays?: number;
  llmPlanning?: boolean;
  scope?: ScopeSettings;
  network?: NetworkSettings;
  externalTools?: ExternalToolsSettings;
}

export interface SessionSummary {
  id: string;
  title: string;
  state: string;
  model: string | null;
  createdAt: string;
  updatedAt: string | null;
}

export interface AppSnapshot {
  product: string;
  version: string;
  status: string;
  /** Non-empty when config or DB startup degraded to a safe fallback. */
  startupWarnings: string[];
  sessions: SessionSummary[];
  settings: SettingsSnapshot;
}

export interface TimelineItem {
  id: string;
  /** user | assistant | activity | system */
  kind: string;
  role: string;
  text: string;
  ts: string | null;
  meta: string | null;
}

export interface BudgetStatus {
  stepsUsed: number;
  stepsMax: number;
  toolCallsUsed: number;
  toolCallsMax: number;
  networkCallsUsed: number;
  networkCallsMax: number;
  callsInWindow: number;
  rpmMax: number;
  tokensUsed: number;
  tokensMax: number;
}

export interface ApprovalSummary {
  id: string;
  sessionId: string;
  tool: string;
  risk: string;
  reason: string | null;
  argsRedacted: string;
  expiresAt: string | null;
}

export interface FindingSummary {
  id: string;
  title: string;
  severity: string;
  status: string;
  verdict: string;
  confidence: string;
  catalogVersion: string;
  tlpLabel: string;
  evidence?: string | null;
  remediation?: string | null;
}

export interface InvestigationView {
  engagementId: string;
  revision: number;
  phase: string;
  catalogVersion: string;
  tlpLabel: string;
  planSteps: number;
  openHypotheses: number;
  coverageRows: number;
  reflections: number;
}

export interface AuditEventView {
  kind: string;
  actor: string;
  stepId: string;
  payloadJson: string;
}

export interface ReportView {
  path: string;
  text: string;
}

export type RuntimeEvent =
  | { kind: "started"; sessionId: string }
  | { kind: "delta"; sessionId: string; text: string }
  | { kind: "finished"; sessionId: string; text: string }
  /** `sessionId` is optional because backend errors are not always scoped. */
  | { kind: "error"; text: string; sessionId?: string }
  | { kind: "status"; state: string }
  | { kind: "activity"; label: string };

export interface RuntimeStatus {
  activeSession: string | null;
  busy: boolean;
}

export interface AppError {
  kind: "config" | "storage" | "invalidInput" | "internal";
  message: string;
}

export type ScopeStatus = "unlocked" | "locked";

export type HarnessPhase =
  | "intake"
  | "recon"
  | "mapping"
  | "hypothesis"
  | "verification"
  | "reporting";

export type HarnessRunStatus = "idle" | "running" | "paused" | "stopped";

export type HarnessControlAction = "pause" | "resume" | "stop" | "set_phase";

export interface SessionProfile {
  sessionId: string;
  programName: string;
  programUrl: string;
  platform: string;
  tlpLabel: string;
  scopeStatus: ScopeStatus;
  inScope: string[];
  outOfScope: string[];
  allowedMethods: string[];
  maxRps: number;
  allowNetworkWrite: boolean;
  roeNotes: string;
  phase: HarnessPhase;
  runStatus: HarnessRunStatus;
  lockedAt: string | null;
  updatedAt: string;
}

export interface SessionProfilePatch {
  programName?: string;
  programUrl?: string;
  platform?: string;
  tlpLabel?: string;
  inScope?: string[];
  outOfScope?: string[];
  allowedMethods?: string[];
  maxRps?: number;
  allowNetworkWrite?: boolean;
  roeNotes?: string;
  phase?: HarnessPhase;
}

export interface BriefImportInput {
  url?: string;
  rawText?: string;
}

export interface BriefImportResult {
  profile: SessionProfile;
  summary: string;
  reportingRules: string[];
  fetchedFromUrl: boolean;
}

export interface EvidenceCapture {
  id: string;
  sessionId: string;
  parentCaptureId: string | null;
  sourceTool: string;
  method: string;
  url: string;
  statusCode: number;
  latencyMs: number;
  requestRedacted: string;
  responseRedacted: string;
  headersJson: string;
  sha256Digest: string;
  findingId: string | null;
  createdAt: string;
}

export interface EvidenceDiff {
  id: string;
  sessionId: string;
  baselineCaptureId: string;
  replayCaptureId: string;
  statusA: number | null;
  statusB: number | null;
  lengthDelta: number;
  variantCount: number;
  invariantCount: number;
  addedLines: string[];
  removedLines: string[];
  signals: string[];
  createdAt: string;
}

export interface ReplayRequestInput {
  baselineCaptureId?: string;
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

export interface ReplayResultView {
  capture: EvidenceCapture;
  diff: EvidenceDiff | null;
}

export function isAppError(value: unknown): value is AppError {
  return (
    typeof value === "object" &&
    value !== null &&
    "kind" in value &&
    "message" in value &&
    typeof (value as AppError).message === "string"
  );
}
