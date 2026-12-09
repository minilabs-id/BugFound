import type { TimelineItem } from "./types";

/**
 * History from the store replaces the timeline, but a message the operator just
 * sent (or a steer) is echoed before the backend has written it. Merge them
 * without ever showing the same line twice: an echo is dropped as soon as the
 * loaded history contains it.
 */
export function mergeEchoes(history: TimelineItem[], echoes: TimelineItem[]): TimelineItem[] {
  if (!echoes.length) return history;
  const remaining = [...echoes];
  for (const item of history) {
    const index = remaining.findIndex(
      (echo) => echo.kind === item.kind && echo.text === item.text,
    );
    if (index >= 0) remaining.splice(index, 1);
  }
  return [...history, ...remaining];
}

/** The operator's own line, shown immediately while the turn starts. */
export function echoItem(kind: "user" | "steer", text: string): TimelineItem {
  return {
    id: `echo-${kind}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    kind,
    role: kind,
    text,
    ts: new Date().toISOString(),
    meta: null,
  };
}
