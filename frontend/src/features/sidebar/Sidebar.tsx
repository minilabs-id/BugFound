import { useMemo, useState } from "react";
import { Icon } from "../../components/Icon";
import type { ApprovalSummary, SessionSummary } from "../../lib/types";

interface Props {
  sessions: SessionSummary[];
  activeSession: string | null;
  runningSessionId: string | null;
  approvals: ApprovalSummary[];
  pendingDelete: string | null;
  creatingSession: boolean;
  onSelect: (id: string) => void;
  onNew: () => void;
  onDelete: (id: string) => void;
  onCancelDelete: () => void;
  onSettings: () => void;
}

export function Sidebar({
  sessions,
  activeSession,
  runningSessionId,
  approvals,
  pendingDelete,
  creatingSession,
  onSelect,
  onNew,
  onDelete,
  onCancelDelete,
  onSettings,
}: Props) {
  const [query, setQuery] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);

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

  const closeSearch = () => {
    setSearchOpen(false);
    setQuery("");
  };

  return (
    <aside className="sidebar" aria-label="Sessions">
      <div className="sidebar-brand-row">
        <div className="sidebar-brand">
          <span className="sidebar-brand-logo">
            <Icon name="brand" size={20} />
          </span>
          <span className="sidebar-brand-name">BugFound</span>
        </div>
      </div>

      <div className="sb-head">
        <span className="sb-head-label">Sessions</span>
        <div className="sb-head-actions">
          <button
            type="button"
            className="icon-button ghost sb-head-icon-btn"
            title="New session (Ctrl+N)"
            aria-label="New session"
            onClick={onNew}
            disabled={creatingSession}
          >
            <Icon name="plus" size={15} />
          </button>
          <button
            type="button"
            className="icon-button ghost sb-head-icon-btn"
            title={searchOpen ? "Close search" : "Search sessions"}
            aria-label={searchOpen ? "Close search" : "Search sessions"}
            aria-expanded={searchOpen}
            onClick={() => (searchOpen ? closeSearch() : setSearchOpen(true))}
          >
            <Icon name="search" size={14} />
          </button>
        </div>
      </div>

      {searchOpen && (
        <div className="sb-search-wrap">
          <Icon name="search" size={13} className="sb-search-icon" />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search sessions"
            aria-label="Search sessions"
            autoFocus
          />
          {query && (
            <button
              type="button"
              className="icon-button ghost sb-search-clear"
              aria-label="Clear search"
              onClick={() => setQuery("")}
            >
              <Icon name="close" size={12} />
            </button>
          )}
        </div>
      )}

      <div className="sb-scroll">
        {filteredSessions.length ? (
          <ul className="sb-sessions">
            {filteredSessions.map((session) => {
              const selected = session.id === activeSession;
              const running = session.id === runningSessionId;
              const pendingCount = pendingBySession.get(session.id) ?? 0;
              return (
                <li
                  className={`sb-sess-item${selected ? " active" : ""}${running ? " is-running" : ""}`}
                  key={session.id}
                >
                  {pendingDelete === session.id ? (
                    <div
                      className="sb-sess-confirm"
                      role="group"
                      aria-label={`Confirm deleting ${session.title}`}
                      onKeyDown={(event) => {
                        if (event.key === "Escape") {
                          event.stopPropagation();
                          onCancelDelete();
                        }
                      }}
                    >
                      <span className="sb-sess-confirm-label">Delete this session?</span>
                      <button type="button" className="button small" autoFocus onClick={onCancelDelete}>
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="button small danger"
                        onClick={() => onDelete(session.id)}
                      >
                        Delete
                      </button>
                    </div>
                  ) : (
                    <>
                      <button
                        type="button"
                        className="sb-sess-open"
                        aria-current={selected ? "true" : undefined}
                        onClick={() => onSelect(session.id)}
                        title={session.title}
                      >
                        <span className="sb-sess-title">{session.title}</span>
                        {pendingCount > 0 && (
                          <span
                            className="sb-sess-pending"
                            title={`${pendingCount} pending approval${pendingCount > 1 ? "s" : ""}`}
                          >
                            <Icon name="alert" size={11} />
                            {pendingCount}
                          </span>
                        )}
                      </button>
                      <button
                        type="button"
                        className="icon-button ghost sb-sess-delete"
                        title="Delete session"
                        aria-label={`Delete ${session.title}`}
                        onClick={() => onDelete(session.id)}
                      >
                        <Icon name="trash" size={13} />
                      </button>
                    </>
                  )}
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="sidebar-empty">
            {query.trim() ? "No matching sessions." : "No sessions yet. Start one from the composer."}
          </p>
        )}
      </div>

      <div className="sidebar-footer">
        <button type="button" className="sb-settings-btn" onClick={onSettings}>
          <Icon name="settings" size={15} />
          <span>Settings</span>
        </button>
      </div>
    </aside>
  );
}
