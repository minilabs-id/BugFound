import { useMemo, useState } from "react";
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
  onCancelDelete: () => void;
  onSettings: () => void;
  onToggleSidebar: () => void;
}

function shortDate(value: string | null): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) {
    return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  }
  return date.toLocaleDateString([], { month: "short", day: "numeric" });
}

export function Sidebar({
  sessions,
  activeSession,
  approvals,
  pendingDelete,
  creatingSession,
  onSelect,
  onNew,
  onDelete,
  onCancelDelete,
  onSettings,
  onToggleSidebar,
}: Props) {
  const [query, setQuery] = useState("");

  const pendingBySession = useMemo(() => {
    const counts = new Map<string, number>();
    for (const approval of approvals) {
      counts.set(approval.sessionId, (counts.get(approval.sessionId) ?? 0) + 1);
    }
    return counts;
  }, [approvals]);

  const filteredSessions = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) return sessions;
    return sessions.filter(
      (session) =>
        session.title.toLowerCase().includes(trimmed) ||
        session.id.toLowerCase().includes(trimmed) ||
        (session.model ?? "").toLowerCase().includes(trimmed),
    );
  }, [query, sessions]);

  return (
    <aside className="sidebar" aria-label="Sessions">
      <div className="sidebar-top">
        <div className="brand">
          <span className="brand-mark"><Icon name="brand" size={18} /></span>
          <span className="brand-name">BugFound</span>
        </div>
        <button
          type="button"
          className="icon-button ghost"
          title="Hide sidebar (Ctrl+B)"
          aria-label="Hide sidebar"
          onClick={onToggleSidebar}
        >
          <Icon name="sessions" size={15} />
        </button>
      </div>

      <button className="new-session" type="button" onClick={onNew} disabled={creatingSession}>
        <Icon name="plus" size={15} />
        <span>New session</span>
      </button>

      <div className="sidebar-search">
        <Icon name="search" size={13} className="sidebar-search-icon" />
        <input
          type="text"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Filter sessions…"
          aria-label="Filter sessions"
        />
        {query && (
          <button
            type="button"
            className="icon-button ghost sidebar-search-clear"
            aria-label="Clear filter"
            onClick={() => setQuery("")}
          >
            <Icon name="close" size={12} />
          </button>
        )}
      </div>

      <div className="sidebar-scroll">
        <div className="sidebar-group">
          <div className="section-heading">
            <span>Sessions</span>
            <span className="section-count">{filteredSessions.length}</span>
          </div>
          {filteredSessions.length ? (
            <ul className="session-list">
              {filteredSessions.map((session) => {
                const selected = session.id === activeSession;
                const pendingCount = pendingBySession.get(session.id) ?? 0;
                const dateLabel = shortDate(session.updatedAt ?? session.createdAt);
                const metaParts = [session.model, dateLabel].filter(Boolean).join(" · ");
                return (
                  <li className="session-row" key={session.id}>
                    <button
                      type="button"
                      className={`session-item${selected ? " is-selected" : ""}`}
                      aria-current={selected ? "true" : undefined}
                      onClick={() => onSelect(session.id)}
                      title={session.title}
                    >
                      <span className="session-item-text">
                        <span className="session-title">{session.title}</span>
                        {metaParts && <span className="session-sub">{metaParts}</span>}
                      </span>
                      {pendingCount > 0 && (
                        <span
                          className="session-attention-count"
                          title={`${pendingCount} pending approval${pendingCount > 1 ? "s" : ""}`}
                          aria-label={`${pendingCount} pending approval${pendingCount > 1 ? "s" : ""}`}
                        >
                          {pendingCount}
                        </span>
                      )}
                    </button>
                    {pendingDelete === session.id ? (
                      <span
                        className="session-confirm"
                        role="group"
                        aria-label={`Confirm deleting ${session.title}`}
                        onKeyDown={(event) => {
                          if (event.key === "Escape") {
                            event.stopPropagation();
                            onCancelDelete();
                          }
                        }}
                      >
                        <button
                          type="button"
                          className="button small"
                          autoFocus
                          onClick={onCancelDelete}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="button small danger"
                          onClick={() => onDelete(session.id)}
                        >
                          Delete
                        </button>
                      </span>
                    ) : (
                      <button
                        type="button"
                        className="icon-button ghost session-delete"
                        title="Delete session"
                        aria-label={`Delete ${session.title}`}
                        onClick={() => onDelete(session.id)}
                      >
                        <Icon name="trash" size={13} />
                      </button>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="sidebar-empty">
              {query.trim() ? "No matching sessions." : "No sessions yet."}
            </p>
          )}
        </div>
      </div>

      <div className="sidebar-footer">
        <button className="nav-button" type="button" onClick={onSettings}>
          <Icon name="settings" size={15} />
          <span>Settings</span>
        </button>
      </div>
    </aside>
  );
}
