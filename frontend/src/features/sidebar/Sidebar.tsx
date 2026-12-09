import { Icon } from "../../components/Icon";
import { formatTime, shortId } from "../../lib/format";
import type { ApprovalSummary, SessionSummary } from "../../lib/types";

interface Props {
  sessions: SessionSummary[];
  activeSession: string | null;
  approvals: ApprovalSummary[];
  /** Session id the runtime is currently working on, if any. */
  busySession: string | null;
  busy: boolean;
  creatingSession: boolean;
  onSelect: (id: string) => void;
  onNew: () => void;
  onDelete: (id: string) => void;
  onSettings: () => void;
  onShortcuts: () => void;
}

/**
 * State is never carried by colour alone: the dot gets a text label beside it,
 * so "running" and "blocked" survive a colour-blind reader and a screenshot.
 */
function stateLabel(state: string, running: boolean): string {
  if (running) return "running";
  switch (state) {
    case "completed":
    case "done":
      return "done";
    case "failed":
    case "blocked":
      return "failed";
    default:
      return "";
  }
}

export function Sidebar({
  sessions,
  activeSession,
  approvals,
  busySession,
  busy,
  creatingSession,
  onSelect,
  onNew,
  onDelete,
  onSettings,
  onShortcuts,
}: Props) {
  // Sessions with a pending approval are the only cross-session signal the
  // sidebar adds on top of the timeline; everything else lives in one place.
  const needsYou = new Map<string, number>();
  for (const approval of approvals) {
    needsYou.set(approval.sessionId, (needsYou.get(approval.sessionId) ?? 0) + 1);
  }

  // Titles are the operator's only way to tell two sessions apart, so a session
  // that needs a decision is named, not shown as a truncated id.
  const titleOf = (id: string) =>
    sessions.find((session) => session.id === id)?.title || shortId(id);

  return (
    <aside className="sidebar" aria-label="Sessions">
      <button className="new-session" type="button" onClick={onNew} disabled={creatingSession}>
        <Icon name="plus" size={16} />
        <span>{creatingSession ? "Creating…" : "New session"}</span>
      </button>

      {needsYou.size > 0 && (
        <div className="sidebar-section needs-section">
          <div className="section-label">
            <Icon name="alert" size={12} /> Needs you
          </div>
          <ul className="session-list">
            {[...needsYou.entries()].map(([id, count]) => (
              <li className="session-row" key={id}>
                <button
                  type="button"
                  className="session-item"
                  onClick={() => onSelect(id)}
                  title={titleOf(id)}
                >
                  <span className="state-dot state-blocked" aria-hidden="true" />
                  <span className="session-title">{titleOf(id)}</span>
                  <span className="needs-count" aria-label={`${count} waiting`}>
                    {count}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="sidebar-section">
        <div className="section-label">
          <Icon name="clock" size={12} /> Recents
        </div>
        {sessions.length ? (
          <ul className="session-list">
            {sessions.map((session) => {
              const selected = session.id === activeSession;
              const running = busy && busySession === session.id;
              const label = stateLabel(session.state, running);
              return (
                <li className="session-row" key={session.id}>
                  <button
                    type="button"
                    className={`session-item${selected ? " is-selected" : ""}`}
                    aria-current={selected ? "true" : undefined}
                    onClick={() => onSelect(session.id)}
                    title={session.title}
                  >
                    <span
                      className={`state-dot ${running ? "state-running" : `state-${session.state}`}`}
                      aria-hidden="true"
                    />
                    <span className="session-title">{session.title}</span>
                    {label && <span className="session-state">{label}</span>}
                    {session.updatedAt && (
                      <span className="session-time">{formatTime(session.updatedAt)}</span>
                    )}
                  </button>
                  <button
                    type="button"
                    className="icon-button ghost session-delete"
                    title="Delete session"
                    aria-label={`Delete session ${session.title}`}
                    onClick={() => onDelete(session.id)}
                  >
                    <Icon name="trash" size={13} />
                  </button>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="sidebar-empty">No sessions yet.</p>
        )}
      </div>

      <div className="sidebar-footer">
        <button className="nav-button" type="button" onClick={onSettings}>
          <Icon name="settings" size={16} />
          <span>Settings</span>
        </button>
        <button className="nav-button" type="button" onClick={onShortcuts}>
          <Icon name="key" size={16} />
          <span>Shortcuts</span>
        </button>
      </div>
    </aside>
  );
}
