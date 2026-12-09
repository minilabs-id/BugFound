/** Mirrors `bugfound-desktop-core::dto`. Never add a secret field here. */

export interface BudgetSnapshot {
  maxSteps: number;
  maxToolCalls: number;
  maxNetworkCalls: number;
  requestsPerMinute: number;
  maxTokens: number;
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
  /** One supervised tool call in an engagement (detail already redacted). */
  | { kind: "toolAction"; tool: string; target: string | null; ok: boolean; detail: string }
  /** A tool call is parked waiting for an operator decision. */
  | { kind: "approvalRequired"; sessionId: string; approvalId: string };

export interface RuntimeStatus {
  activeSession: string | null;
  busy: boolean;
}

export interface AppError {
  kind: "config" | "storage" | "invalidInput" | "internal";
  message: string;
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
