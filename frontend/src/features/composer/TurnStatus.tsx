import { useEffect, useState } from "react";
import { formatElapsed } from "../../lib/format";

function formatActivity(raw: string): string {
  if (raw === "thinking") return "Thinking…";
  const step = raw.match(/^step (\d+)$/);
  if (step) return `Step ${step[1]}`;
  if (raw.startsWith("running ")) return `Running ${raw.slice("running ".length)}…`;
  return raw.endsWith("…") ? raw : `${raw}…`;
}

interface Props {
  busy: boolean;
  stopping: boolean;
  streaming: boolean;
  waitingApproval: boolean;
  /** Title of the session that owns the running turn when it is not the one on screen. */
  elsewhereLabel?: string | null;
  /** Latest supervised action reported by the backend, if any. */
  activity?: string | null;
  startedAt: number | null;
}

/**
 * Minicode-style single status slot above the composer: one shimmering label
 * plus an elapsed timer. It lives outside the transcript so the running state
 * never mutates chat history.
 */
export function TurnStatus({
  busy,
  stopping,
  streaming,
  waitingApproval,
  elsewhereLabel = null,
  activity = null,
  startedAt,
}: Props) {
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!busy || !startedAt) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [busy, startedAt]);

  if (!busy) return null;

  let label = "Thinking…";
  if (stopping) {
    label = "Stopping turn…";
  } else if (elsewhereLabel) {
    label = `Running · ${elsewhereLabel}`;
  } else if (waitingApproval) {
    label = "Waiting for approval…";
  } else if (activity) {
    label = formatActivity(activity);
  } else if (streaming) {
    label = "Writing response…";
  }

  const elapsed = startedAt ? formatElapsed(Math.max(0, now - startedAt)) : null;

  return (
    <div
      className="running-banner"
      role="status"
      aria-live="polite"
      aria-atomic="true"
      title={label}
    >
      <span className="running-banner-text">{label}</span>
      {elapsed && <span className="running-banner-dur tabular">{elapsed}</span>}
    </div>
  );
}
