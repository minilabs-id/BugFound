import { useEffect, useState } from "react";
import { formatElapsed } from "../../lib/format";

interface Props {
  busy: boolean;
  stopping: boolean;
  streaming: boolean;
  waitingApproval: boolean;
  /** Title of the session that owns the running turn when it is not the one on screen. */
  elsewhereLabel?: string | null;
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

  let label = "Working…";
  if (stopping) {
    label = "Stopping turn…";
  } else if (elsewhereLabel) {
    label = `Running · ${elsewhereLabel}`;
  } else if (waitingApproval) {
    label = "Waiting for approval…";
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
