/**
 * Which turn belongs to which conversation.
 *
 * The runtime runs one turn at a time but the operator can look at any session.
 * Every decision about what to paint (streaming text, the working indicator,
 * whether Enter stops or steers) goes through these helpers so the answer
 * cannot drift between components.
 */

export interface TurnScope {
  activeSession: string | null;
  busy: boolean;
}

export interface StreamState {
  sessionId: string;
  text: string;
}

/** True when a turn is running but in a session other than the visible one. */
export function turnIsElsewhere(status: TurnScope, visible: string | null): boolean {
  return status.busy && status.activeSession !== null && status.activeSession !== visible;
}

/** True when the visible conversation should show the working indicator. */
export function turnShowsActivity(status: TurnScope, visible: string | null): boolean {
  return status.busy && !turnIsElsewhere(status, visible);
}

/**
 * Streaming text is only ever painted into the conversation that owns it.
 * An unscoped stream (no session yet) belongs to nothing and is not shown.
 */
export function visibleStream(stream: StreamState | null, visible: string | null): string | null {
  if (!stream) return null;
  return stream.sessionId === visible ? stream.text : null;
}
