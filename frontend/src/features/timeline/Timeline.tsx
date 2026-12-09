import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../../components/Icon";
import { Logo } from "../../components/Logo";
import { formatDuration, formatTime } from "../../lib/format";
import type { ApprovalSummary, TimelineItem } from "../../lib/types";
import type { ViewMode } from "../../state/uiStore";
import { ApprovalCard } from "../approvals/ApprovalCard";
import { MessageText } from "./MessageText";
import { ToolStep } from "./ToolStep";

interface Props {
  messages: TimelineItem[];
  /** Live assistant text from the runtime Channel, not yet in durable history. */
  stream: string | null;
  busy: boolean;
  stopping: boolean;
  viewMode: ViewMode;
  approvals: ApprovalSummary[];
  deciding: string | null;
  /** How long the visible turn has been running, if one is. */
  elapsedMs: number | null;
  decide: (approval: ApprovalSummary, decision: "approve" | "deny") => void;
  onToggleViewMode: () => void;
  /** Fill the composer with a starter prompt (empty-state cards). */
  onPromptPick?: (prompt: string) => void;
}

function isToolFailure(text: string): boolean {
  return text.startsWith("Gagal tool") || /^Tool (failed|error)/i.test(text);
}

/** Distance from the bottom, in px, that still counts as "following the stream". */
const STICK_THRESHOLD = 48;

function CopyMessage({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="icon-button ghost message-copy"
      title={copied ? "Copied" : "Copy message"}
      aria-label={copied ? "Copied" : "Copy message"}
      onClick={() => {
        void navigator.clipboard.writeText(text).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1400);
        });
      }}
    >
      <Icon name={copied ? "check" : "copy"} size={13} />
    </button>
  );
}

function ActivityRow({ item }: { item: TimelineItem }) {
  return (
    <details className="activity-row">
      <summary>
        <Icon name="core" size={12} />
        <span className="activity-text">{item.text}</span>
        {item.meta && <span className="activity-meta">{item.meta}</span>}
        {item.ts && <span className="activity-meta">{formatTime(item.ts)}</span>}
      </summary>
      <div className="activity-detail">
        {item.meta && <div className="activity-meta">{item.meta}</div>}
        <pre>
          <code>{item.text}</code>
        </pre>
      </div>
    </details>
  );
}

export function Timeline({
  messages,
  stream,
  busy,
  stopping,
  viewMode,
  approvals,
  deciding,
  elapsedMs,
  decide,
  onToggleViewMode,
  onPromptPick,
}: Props) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [stuck, setStuck] = useState(true);

  const visible = useMemo(
    () => (viewMode === "verbose" ? messages : messages.filter((item) => item.kind !== "activity")),
    [messages, viewMode],
  );

  // Follow new output only while the operator is already at the bottom. Reading
  // evidence in the middle of a long turn must not keep yanking the view down.
  useEffect(() => {
    const node = scrollRef.current;
    if (node && stuck) node.scrollTop = node.scrollHeight;
  }, [visible, stream, busy, approvals.length, stuck]);

  const onScroll = useCallback(() => {
    const node = scrollRef.current;
    if (!node) return;
    const distance = node.scrollHeight - node.scrollTop - node.clientHeight;
    setStuck(distance <= STICK_THRESHOLD);
  }, []);

  const jumpToLatest = useCallback(() => {
    const node = scrollRef.current;
    if (!node) return;
    node.scrollTop = node.scrollHeight;
    setStuck(true);
  }, []);

  // One polite region for the *state*, never for the whole transcript: the old
  // aria-live on the scrolling list re-announced every message on every delta.
  const status = stopping
    ? "Stopping"
    : busy
      ? approvals.length
        ? "Waiting for your decision"
        : elapsedMs !== null
          ? `Working · ${formatDuration(elapsedMs)}`
          : "Working"
      : "";

  return (
    <div className="timeline-wrap">
      <section className="timeline" ref={scrollRef} onScroll={onScroll}>
        {/* The toolbar describes a conversation that does not exist yet in the
            empty state: hiding activity is meaningless with zero messages, so
            the chrome appears only once there is something to describe. */}
        {messages.length > 0 && (
          <div className="timeline-toolbar">
            <span className="section-label">Conversation</span>
            <button
              type="button"
              className="text-button"
              onClick={onToggleViewMode}
              title="Show or hide every collapsed tool activity row"
              aria-pressed={viewMode === "verbose"}
            >
              {viewMode === "verbose" ? "Hide activity" : "Show activity"}
            </button>
          </div>
        )}

        {messages.length === 0 && !stream && !busy && (
          <div className="empty-state">
            <span className="empty-icon">
              <Logo size={26} />
            </span>
            <h1>Start with a target or a question</h1>
            <p>Paste a URL to run a supervised engagement, or ask anything.</p>
            <div className="starter-cards">
              <button
                type="button"
                className="starter-card"
                onClick={() => onPromptPick?.("https://")}
              >
                <Icon name="target" size={16} />
                <span>
                  <strong>Paste a target URL</strong>
                  <small>Starts a supervised engagement — you confirm first</small>
                </span>
              </button>
              <button
                type="button"
                className="starter-card"
                onClick={() => onPromptPick?.("Summarize what this session has found so far.")}
              >
                <Icon name="finding" size={16} />
                <span>
                  <strong>Review findings</strong>
                  <small>Ask for a summary of proven findings and open leads</small>
                </span>
              </button>
              <button
                type="button"
                className="starter-card"
                onClick={() => onPromptPick?.("Show me the current scope and budget.")}
              >
                <Icon name="eye" size={16} />
                <span>
                  <strong>Check scope &amp; budget</strong>
                  <small>What is in bounds, and how much is left</small>
                </span>
              </button>
            </div>
          </div>
        )}

        <div className="message-list">
          {visible.map((item) => {
            if (item.kind === "tool") return <ToolStep item={item} key={item.id} />;
            if (item.kind === "activity") return <ActivityRow item={item} key={item.id} />;
            if (item.kind === "steer") {
              return (
                <div className="steer-row" key={item.id}>
                  <Icon name="send" size={12} />
                  <span>You steered: {item.text}</span>
                </div>
              );
            }
            const tool = isToolFailure(item.text);
            return (
              <div key={item.id} className={`message message-${tool ? "tool" : item.kind}`}>
                {!tool && item.kind !== "user" && (
                  <span className="message-icon">
                    {item.kind === "system" ? <Icon name="alert" size={14} /> : <Logo size={13} />}
                  </span>
                )}
                <div className="message-text">
                  <MessageText text={item.text} />
                </div>
                <div className="message-rail">
                  {item.ts && <span className="message-time">{formatTime(item.ts)}</span>}
                  <CopyMessage text={item.text} />
                </div>
              </div>
            );
          })}

          {stream && (
            <div className="message message-assistant streaming">
              <span className="message-icon">
                <Logo size={13} />
              </span>
              <div className="message-text">
                <MessageText text={stream} />
                <span className="stream-caret" />
              </div>
            </div>
          )}

          {busy &&
            !stream &&
            (stopping ? (
              <div className="message message-tool">Stopping…</div>
            ) : (
              <div className="message message-assistant typing" aria-hidden="true">
                <span />
                <span />
                <span />
              </div>
            ))}

          {approvals.length > 0 && (
            <div className="inline-approvals">
              <div className="section-label">
                <Icon name="alert" size={12} /> Needs a decision
                <span className="needs-count">{approvals.length}</span>
              </div>
              {approvals.map((approval) => (
                <ApprovalCard
                  key={approval.id}
                  approval={approval}
                  decide={decide}
                  deciding={deciding === approval.id}
                  inline
                />
              ))}
            </div>
          )}
        </div>
      </section>

      <div className="timeline-status" role="status" aria-live="polite">
        {status}
      </div>

      {!stuck && (
        <button type="button" className="jump-latest" onClick={jumpToLatest}>
          <Icon name="arrowDown" size={14} />
          <span>Jump to latest</span>
        </button>
      )}
    </div>
  );
}
