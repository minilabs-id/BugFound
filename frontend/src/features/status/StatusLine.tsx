import { memo, useEffect, useState } from "react";
import { formatDuration, formatTokens } from "../../lib/format";
import type { BudgetStatus } from "../../lib/types";
import { Icon } from "../../components/Icon";

interface Props {
  /** Phase inferred from runtime events in the parent. */
  phase: "working" | "waiting-approval" | "stopping" | null;
  /** Turn start time (ms since epoch); null when no turn is running. */
  startedAt: number | null;
  budget: BudgetStatus | null;
  onStop: () => void;
}

/**
 * One calm line above the composer: what the agent is doing, how long, how
 * much it has spent, and the way out. Replaces the scattered status texts
 * (header-status + timeline-status) with a single source of truth.
 */
export const StatusLine = memo(function StatusLine({ phase, startedAt, budget, onStop }: Props) {
  // Tick locally so the elapsed counter advances every second without
  // depending on the 1.5s status poll in the parent.
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!startedAt) return undefined;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [startedAt]);

  if (!phase) return null;

  const elapsedMs = startedAt ? Math.max(0, now - startedAt) : null;

  const tokens =
    budget && budget.tokensMax > 0
      ? `${formatTokens(budget.tokensUsed)} / ${formatTokens(budget.tokensMax)} tok`
      : budget
        ? `${formatTokens(budget.tokensUsed)} tok`
        : null;

  const label =
    phase === "stopping"
      ? "Stopping…"
      : phase === "waiting-approval"
        ? "Waiting for your decision"
        : "Working";

  return (
    <div className={`status-line is-${phase}`} role="status" aria-live="polite">
      <span className="status-dot" aria-hidden="true" />
      <span className="status-label">{label}</span>
      {elapsedMs !== null && <span className="status-meta">{formatDuration(elapsedMs)}</span>}
      {tokens && <span className="status-meta">{tokens}</span>}
      {phase !== "stopping" && (
        <button
          type="button"
          className="status-stop"
          onClick={onStop}
          title="Stop the running turn (Esc)"
          aria-label="Stop the running turn"
        >
          <Icon name="stop" size={11} />
        </button>
      )}
    </div>
  );
});
