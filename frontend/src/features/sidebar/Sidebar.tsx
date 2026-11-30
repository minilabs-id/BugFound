import { Icon } from "../../components/Icon";
import type { ApprovalSummary, SessionSummary } from "../../lib/types";

interface Props {
  sessions: SessionSummary[];
  activeSession: string | null;
  approvals: ApprovalSummary[];
  pendingDelete: string | null;
  creatingSession: boolean;
  open: boolean;
  onSelect: (id: string) => void;
  onNew: () => void;
  onDelete: (id: string) => void;
  onSettings: () => void;
  onShortcuts: () => void;
  onToggleSidebar: () => void;
}

export function Sidebar({
  sessions,
  activeSession,
  approvals,
  pendingDelete,
  creatingSession,
  open,
  onSelect,
  onNew,
  onDelete,
  onSettings,
  onShortcuts,
  onToggleSidebar,
}: Props) {
  const needsYou = new Map<string, number>();
  for (const approval of approvals) {
    needsYou.set(approval.sessionId, (needsYou.get(approval.sessionId) ?? 0) + 1);
  }

  return (
    <aside className="sidebar" aria-label="Sessions">
      <div className="brand">
        <span className="brand-mark"><Icon name="brand" size={18} /></span>
        <span className="brand-name">BugFound</span>
      </div>

      <button className="new-session" type="button" onClick={onNew} disabled={creatingSession}>
        <Icon name="plus" size={16} />
        <span>New session</span>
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
                  title={`Open session ${id.slice(0, 8)}`}
                >
                  <span className="state-dot state-blocked" aria-hidden="true" />
                  <span className="session-title mono">{id.slice(0, 8)}</span>
                  <span className="needs-count">{count}</span>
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
              return (
                <li className="session-row" key={session.id}>
                  <button
                    type="button"
                    className={`session-item${selected ? " is-selected" : ""}`}
                    aria-current={selected ? "true" : undefined}
                    onClick={() => onSelect(session.id)}
                    title={session.title}
                  >
                    <span className={`state-dot state-${session.state}`} aria-hidden="true" />
                    <span className="session-title">{session.title}</span>
                  </button>
                  <button
                    type="button"
                    className={`icon-button ghost session-delete${pendingDelete === session.id ? " is-armed" : ""}`}
                    title={pendingDelete === session.id ? "Confirm delete" : "Delete session"}
                    aria-label={pendingDelete === session.id ? "Confirm delete session" : "Delete session"}
                    onClick={() => onDelete(session.id)}
                  >
                    <Icon name={pendingDelete === session.id ? "check" : "trash"} size={13} />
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
          <Icon name="core" size={16} />
          <span>Shortcuts</span>
        </button>
        <button className="nav-button" type="button" onClick={onToggleSidebar}>
          <Icon name="monitor" size={16} />
          <span>{open ? "Hide sidebar" : "Show sidebar"}</span>
        </button>
      </div>
    </aside>
  );
}
