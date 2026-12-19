import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../../components/Icon";
import {
  formatMessageTime,
  groupTimelineItems,
  isNearBottom,
  type ActivityGroupBlock,
} from "../../lib/timelineBlocks";
import type { ApprovalSummary, TimelineItem } from "../../lib/types";
import type { ViewMode } from "../../state/uiStore";
import { ApprovalCard } from "../approvals/ApprovalCard";
import { MessageText } from "./MessageText";

interface Props {
  messages: TimelineItem[];
  /** Live assistant text from the runtime Channel, not yet in durable history. */
  stream: string | null;
  busy: boolean;
  stopping: boolean;
  viewMode: ViewMode;
  approvals: ApprovalSummary[];
  highlightedApprovalId?: string | null;
  decide: (approval: ApprovalSummary, decision: "approve" | "deny") => void;
  onSelectStarter: (value: string) => void;
}

const STARTERS = [
  {
    title: "Baca policy & kunci scope",
    desc: "Tempel URL policy atau teks scope; agent membaca ROE dan minta approval untuk mengunci scope.",
    value: "Saya mau ikut program bug bounty ini. Baca policy di [tempel URL policy] lalu ringkas scope & ROE-nya.",
  },
  {
    title: "Mulai recon & pengujian",
    desc: "Setelah scope terkunci, agent memetakan aset dan menguji temuan sesuai ROE.",
    value: "Setelah scope dikunci, mulai recon awal dan susun rencana pengujian.",
  },
  {
    title: "Validasi temuan & laporan",
    desc: "Simpan bukti, validasi finding, lalu render laporan Markdown.",
    value: "Bantu validasi temuan yang ada, simpan bukti, dan siapkan laporan Markdown.",
  },
];

function extractChannel(meta: string | null): string | null {
  if (!meta) return null;
  const parts = meta
    .split("·")
    .map((p) => p.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : null;
}

function ActivityGroup({ block }: { block: ActivityGroupBlock }) {
  const count = block.items.length;
  // Activity groups contain lifecycle events too (session.created, step.start,
  // …), so calling them "tool steps" overstates what happened.
  const label = `${count} ${count === 1 ? "event" : "events"}`;

  return (
    <details className="activity-group">
      <summary className="activity-group-summary">
        <Icon name="chevronRight" size={12} className="activity-chevron" />
        <span className="activity-group-count">{label}</span>
        {block.channels.length > 0 && (
          <span className="activity-group-channels mono">
            {block.channels.join(", ")}
          </span>
        )}
        {block.timeRange && (
          <span className="activity-group-time mono tabular">{block.timeRange}</span>
        )}
      </summary>
      <div className="activity-group-list">
        {block.items.map((entry) => {
          const stepTime = formatMessageTime(entry.ts);
          const channel = extractChannel(entry.meta);
          return (
            <div className="activity-step-row" key={entry.id}>
              {stepTime && (
                <span className="activity-step-time mono tabular">{stepTime}</span>
              )}
              {channel && (
                <span className="activity-step-channel mono">{channel}</span>
              )}
              <span className="activity-step-text mono">{entry.text}</span>
            </div>
          );
        })}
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
  highlightedApprovalId,
  decide,
  onSelectStarter,
}: Props) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const nearBottomRef = useRef(true);
  const prevFirstIdRef = useRef<string | null>(null);
  const prevMsgCountRef = useRef(0);
  const [showJumpLatest, setShowJumpLatest] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  const blocks = useMemo(
    () => groupTimelineItems(messages, viewMode),
    [messages, viewMode],
  );

  const hasContent = blocks.length > 0 || Boolean(stream) || busy || approvals.length > 0;

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const handleScroll = useCallback(() => {
    const node = scrollRef.current;
    if (!node) return;
    const near = isNearBottom({
      scrollHeight: node.scrollHeight,
      scrollTop: node.scrollTop,
      clientHeight: node.clientHeight,
    });
    nearBottomRef.current = near;
    setShowJumpLatest(!near);
  }, []);

  const jumpToLatest = useCallback(() => {
    const node = scrollRef.current;
    if (!node) return;
    nearBottomRef.current = true;
    setShowJumpLatest(false);
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    node.scrollTo({ top: node.scrollHeight, behavior: reduceMotion ? "auto" : "smooth" });
  }, []);

  useEffect(() => {
    const node = scrollRef.current;
    if (!node) return;

    const firstId = messages[0]?.id ?? null;
    const lastMessage = messages[messages.length - 1];
    const switchedSession = firstId !== prevFirstIdRef.current;
    const userJustSent =
      messages.length > prevMsgCountRef.current && lastMessage?.kind === "user";

    prevFirstIdRef.current = firstId;
    prevMsgCountRef.current = messages.length;

    if (switchedSession || userJustSent) {
      nearBottomRef.current = true;
      setShowJumpLatest(false);
      node.scrollTop = node.scrollHeight;
      return;
    }

    if (nearBottomRef.current) {
      node.scrollTop = node.scrollHeight;
    } else {
      setShowJumpLatest(true);
    }
  }, [messages, stream, busy, approvals, viewMode]);

  const copyMessage = useCallback(async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopiedId(null), 1600);
    } catch {
      /* Clipboard may be unavailable in restricted contexts. */
    }
  }, []);

  return (
    <div className="timeline-wrap">
      <section
        className="timeline"
        aria-live="polite"
        ref={scrollRef}
        onScroll={handleScroll}
      >
        <div className="timeline-inner">
          {!hasContent && (
            <div className="empty-state">
              <span className="empty-icon">
                <Icon name="brand" size={28} />
              </span>
              <h1>Bug bounty agent</h1>
              <p>
                Tempel URL policy atau tulis target di chat. Agent membaca Scope &amp; ROE,
                meminta approval untuk mengunci scope, lalu menjalankan recon sampai laporan.
              </p>
              <div className="welcome-starters">
                {STARTERS.map((item) => (
                  <button
                    key={item.title}
                    type="button"
                    className="starter-card"
                    onClick={() => onSelectStarter(item.value)}
                  >
                    <span className="starter-card-title">{item.title}</span>
                    <span className="starter-card-desc">{item.desc}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {hasContent && (
            <div className="message-list">
              {blocks.map((block, index) => {
                if (block.type === "activity-group") {
                  return <ActivityGroup key={block.id} block={block} />;
                }

                const { item, isToolFailure } = block;
                if (isToolFailure) {
                  return (
                    <div key={item.id} className="message-tool is-failure">
                      <MessageText text={item.text} />
                    </div>
                  );
                }

                const turnBreak = index > 0 && item.kind === "user";
                const timeLabel = formatMessageTime(item.ts);
                const isCopied = copiedId === item.id;

                return (
                  <div
                    key={item.id}
                    className={`message message-${item.kind}${turnBreak ? " message-turn-break" : ""}`}
                  >
                    <div className="message-body">
                      <div className="message-bubble">
                        <div className="message-text">
                          <MessageText text={item.text} />
                        </div>
                      </div>
                      <div className="message-actions">
                        <button
                          type="button"
                          className="message-action-btn"
                          onClick={() => copyMessage(item.id, item.text)}
                          aria-label="Copy message"
                        >
                          <Icon name={isCopied ? "check" : "copy"} size={12} />
                          <span>{isCopied ? "Copied" : "Copy"}</span>
                        </button>
                        {item.kind === "user" && (
                          <button
                            type="button"
                            className="message-action-btn"
                            onClick={() => onSelectStarter(item.text)}
                            aria-label="Reuse prompt"
                          >
                            <Icon name="reuse" size={12} />
                            <span>Reuse</span>
                          </button>
                        )}
                        {timeLabel && (
                          <time
                            className="message-time tabular"
                            dateTime={item.ts ?? undefined}
                          >
                            {timeLabel}
                          </time>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}

              {stream && (
                <div className="message message-assistant streaming">
                  <div className="message-body">
                    <div className="message-bubble">
                      <div className="message-text">
                        <MessageText text={stream} />
                        <span className="stream-caret" />
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {busy &&
                !stream &&
                (stopping ? (
                  <div className="message-tool">Stopping turn…</div>
                ) : (
                  <div className="typing" aria-label="Working">
                    <span />
                    <span />
                    <span />
                  </div>
                ))}

              {approvals.length > 0 && (
                <div className="inline-approvals-wrap">
                  <div className="inline-approvals-label">
                    Waiting for approval
                  </div>
                  <div className="inline-approvals">
                    {approvals.map((approval) => (
                      <ApprovalCard
                        key={approval.id}
                        approval={approval}
                        decide={decide}
                        highlighted={highlightedApprovalId === approval.id}
                      />
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      {showJumpLatest && hasContent && (
        <button
          type="button"
          className="jump-latest-btn"
          onClick={jumpToLatest}
          aria-label="Jump to latest messages"
        >
          <Icon name="arrowDown" size={13} />
          <span>Jump to latest</span>
        </button>
      )}
    </div>
  );
}
