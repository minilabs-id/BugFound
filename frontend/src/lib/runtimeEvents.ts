import type { RuntimeEvent, RuntimeStatus } from "./types";

/** Pure, testable core of the runtime event handler in `App.tsx`. */
export interface RuntimeUiState {
  status: RuntimeStatus;
  events: RuntimeEvent[];
  /** Latest live activity label from the runner, cleared at turn boundaries. */
  activity: string | null;
}

const HISTORY_LIMIT = 40;

export function applyRuntimeEvent(state: RuntimeUiState, event: RuntimeEvent): RuntimeUiState {
  let status = state.status;
  let activity = state.activity;

  switch (event.kind) {
    case "started":
    case "delta":
      status = { activeSession: event.sessionId, busy: true };
      if (event.kind === "started") activity = null;
      break;
    case "activity":
      activity = event.label;
      break;
    case "finished":
      // An empty session id means an unscoped terminal event (e.g. an
      // engagement summary). A late event from a *different* real session must
      // not clear a newly started session's busy state.
      if (!event.sessionId || event.sessionId === status.activeSession) {
        status = { activeSession: null, busy: false };
        activity = null;
      }
      break;
    case "error":
      // Local failures may carry the session that caused them. Only clear that
      // session; an unattributed error is treated as a terminal command error.
      if (!event.sessionId || event.sessionId === status.activeSession) {
        status = { activeSession: null, busy: false };
        activity = null;
      }
      break;
    case "status":
    default:
      break;
  }

  const last = state.events[state.events.length - 1];
  const repeatedError =
    event.kind === "error" && last?.kind === "error" && last.text === event.text;

  return {
    status,
    activity,
    events: repeatedError ? state.events : [...state.events.slice(-HISTORY_LIMIT), event],
  };
}

/** Human-readable message for anything thrown across IPC or by the renderer. */
export function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  if (typeof error === "string" && error.trim()) return error;
  if (typeof error === "object" && error !== null && "message" in error) {
    const message = (error as { message: unknown }).message;
    if (typeof message === "string" && message.trim()) return message;
  }
  try {
    return JSON.stringify(error) ?? String(error);
  } catch {
    return String(error);
  }
}

/** Replaces the old raw `JSON.stringify(event)` line in the event feed. */
export function describeEvent(event: RuntimeEvent): string {
  // Defensive: older/other emitters may still send snake_case session ids.
  const session = (event as { sessionId?: string | null }).sessionId ?? "";
  const short = session.slice(0, 8) || "session";
  switch (event.kind) {
    case "started":
      return `started · ${short}`;
    case "delta":
      return `delta · ${short} · ${event.text}`;
    case "finished":
      return `finished · ${short} · ${event.text}`;
    case "error":
      return `error · ${event.text}`;
    case "status":
      return `status · ${event.state}`;
    case "activity":
      return `activity · ${event.label}`;
    default:
      return `event · ${String((event as { kind?: string }).kind ?? "unknown")}`;
  }
}

const TOOL_FAILURE_PREFIXES = [
  "tool failed",
  "tool error",
  "gagal tool",
  "tool",
];

/** True when a timeline item's text looks like a tool failure report.
 *  Single source so the Timeline and any future surface share the same
 *  vocabulary instead of each hardcoding prefixes. */
export function isToolFailureText(text: string): boolean {
  const lower = text.trim().toLowerCase();
  return (
    TOOL_FAILURE_PREFIXES.some((prefix) => lower.startsWith(prefix)) &&
    /(fail|gagal|error|denied|reject)/i.test(text)
  );
}
