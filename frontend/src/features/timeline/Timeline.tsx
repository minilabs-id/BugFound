import { useEffect, useRef } from "react";
import { Icon } from "../../components/Icon";
import type { ApprovalSummary, TimelineItem } from "../../lib/types";
import type { ViewMode } from "../../state/uiStore";
import { ApprovalCard } from "../approvals/ApprovalCard";
import { MessageText } from "./MessageText";
import { isToolFailureText } from "../../lib/runtimeEvents";

interface Props {
  messages: TimelineItem[];
  /** Live assistant text from the runtime Channel, not yet in durable history. */
  stream: string | null;
  busy: boolean;
  stopping: boolean;
  viewMode: ViewMode;
  approvals: ApprovalSummary[];
  decide: (approval: ApprovalSummary, decision: "approve" | "deny") => void;
  onToggleViewMode: () => void;
  onStartEngagement: () => void;
}

export function Timeline({
  messages,
  stream,
  busy,
  stopping,
  viewMode,
  approvals,
  decide,
  onToggleViewMode,
  onStartEngagement,
}: Props) {
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const node = scrollRef.current;
    if (node) node.scrollTop = node.scrollHeight;
  }, [messages, stream, busy, viewMode]);

  const visible = viewMode === "verbose"
    ? messages
    : messages.filter((item) => item.kind !== "activity");

  return (
    <section className="timeline" aria-live="polite" ref={scrollRef}>
      <div className="timeline-toolbar">
        <span className="section-label">Conversation</span>
        <button
          type="button"
          className="text-button"
          onClick={onToggleViewMode}
          title="Show or hide collapsed tool activity"
        >
          {viewMode === "verbose" ? "Normal view" : "Verbose view"}
        </button>
      </div>

      {visible.length === 0 && !stream && !busy && (
        <div className="empty-state welcome-state">
          <span className="empty-icon"><Icon name="brand" size={28} /></span>
          <h1>Welcome to BugFound</h1>
          <p>Type a program URL to start an engagement, or send a message directly below.</p>
          <button type="button" className="button primary" onClick={onStartEngagement}>
            <Icon name="target" size={14} /> Start engagement
          </button>
        </div>
      )}

      <div className="message-list">
        {visible.map((item) => {
          if (item.kind === "activity") {
            return (
              <details className="activity-row" key={item.id}>
                <summary>
                  <Icon name="core" size={12} />
                  <span>{item.text}</span>
                  {item.meta && <span className="activity-meta">{item.meta}</span>}
                </summary>
                <div className="activity-detail">{item.meta ?? item.text}</div>
              </details>
            );
          }
          const tool = isToolFailureText(item.text);
          return (
            <div key={item.id} className={`message message-${tool ? "tool" : item.kind}`}>
              {!tool && item.kind !== "user" && (
                <span className="message-icon">
                  <Icon name={item.kind === "system" ? "alert" : "brand"} size={14} />
                </span>
              )}
              <div className="message-text"><MessageText text={item.text} /></div>
            </div>
          );
        })}

        {stream && (
          <div className="message message-assistant streaming">
            <span className="message-icon"><Icon name="brand" size={14} /></span>
            <div className="message-text"><MessageText text={stream} /><span className="stream-caret" /></div>
          </div>
        )}

        {busy && !stream && (stopping ? (
          <div className="message message-tool">Stopping…</div>
        ) : (
          <div className="message message-assistant typing" aria-label="Working">
            <span /><span /><span />
          </div>
        ))}

        {approvals.length > 0 && (
          <div className="inline-approvals">
            <div className="section-label"><Icon name="alert" size={12} /> Needs a decision</div>
            {approvals.map((approval) => (
              <ApprovalCard key={approval.id} approval={approval} decide={decide} inline />
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
