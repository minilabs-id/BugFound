import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../../components/Icon";
import {
  buildTimelineTurns,
  formatMessageTime,
  groupTimelineItems,
  isNearBottom,
  turnDurationMs,
  type ActivityGroupBlock,
  type MessageBlock,
  type TimelineTurn,
} from "../../lib/timelineBlocks";
import { formatElapsed } from "../../lib/format";
import { isToolFailureText } from "../../lib/runtimeEvents";
import type { ApprovalSummary, TimelineItem } from "../../lib/types";
import { ApprovalCard } from "../approvals/ApprovalCard";
import { MessageText } from "./MessageText";

interface Props {
  messages: TimelineItem[];
  /** Live assistant text from the runtime Channel, not yet in durable history. */
  stream: string | null;
  busy: boolean;
  stopping: boolean;
  approvals: ApprovalSummary[];
  highlightedApprovalId?: string | null;
  decide: (approval: ApprovalSummary, decision: "approve" | "deny") => void;
  onSelectStarter: (value: string) => void;
}

const STARTERS = [
  {
    title: "Baca policy & kunci scope",
    desc: "Tempel URL policy; agent merangkum Scope & ROE.",
    value: "Saya mau ikut program bug bounty ini. Baca policy di [tempel URL policy] lalu ringkas scope & ROE-nya.",
  },
  {
    title: "Mulai recon",
    desc: "Petakan aset dan uji sesuai ROE setelah scope terkunci.",
    value: "Setelah scope dikunci, mulai recon awal dan susun rencana pengujian.",
  },
  {
    title: "Validasi & laporan",
    desc: "Simpan bukti, validasi finding, lalu render laporan Markdown.",
    value: "Bantu validasi temuan yang ada, simpan bukti, dan siapkan laporan Markdown.",
  },
];

function extractChannel(meta: string | null): string | null {
  if (!meta) return null;
  const parts = meta
    .split("·")
    .map((part) => part.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : null;
}

function ActivityGroup({ block }: { block: ActivityGroupBlock }) {
  const count = block.items.length;
  const failures = block.items.filter((entry) => isToolFailureText(entry.text)).length;
  const counts = new Map<string, number>();
  for (const entry of block.items) {
    const channel = extractChannel(entry.meta) ?? "event";
    counts.set(channel, (counts.get(channel) ?? 0) + 1);
  }
  const parts = [...counts.entries()].slice(0, 5);
  const hidden = counts.size - parts.length;
  const recap = parts.map(([channel, n]) => `${n} ${channel}`).join(" · ");
  const summary = hidden > 0 ? `${recap} · +${hidden}` : recap;
  return (
    <details className={`turn-act${failures > 0 ? " has-failure" : ""}`}>
      <summary
        className="act-chip"
        aria-label={`${count} activity ${count === 1 ? "event" : "events"}: ${summary}${
          failures > 0 ? `, ${failures} failed` : ""
        }`}
      >
        <Icon name="chevronRight" size={12} className="act-chip-chev" />
        <span className="act-chip-text">{summary}</span>
        {failures > 0 && <span className="act-chip-fail">{failures} failed</span>}
      </summary>
      <div className="turn-act-panel">
        <div className="turn-act-list">
          {block.items.map((entry) => {
            const time = formatMessageTime(entry.ts);
            const channel = extractChannel(entry.meta);
            const meta = [time, channel].filter(Boolean).join(" · ");
            const failure = isToolFailureText(entry.text);
            return (
              <div className={`turn-act-row${failure ? " is-failure" : ""}`} key={entry.id}>
                {meta && <span className="turn-act-row-meta mono tabular">{meta}</span>}
                <span className="turn-act-row-text">{entry.text}</span>
              </div>
            );
          })}
        </div>
      </div>
    </details>
  );
}

function turnReplyText(turn: TimelineTurn): string {
  return turn.blocks
    .filter(
      (block): block is MessageBlock =>
        block.type === "message" && !block.isToolFailure && block.item.kind !== "user",
    )
    .map((block) => block.item.text)
    .join("\n\n");
}

export function Timeline({
  messages,
  stream,
  busy,
  stopping,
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
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  const blocks = useMemo(() => groupTimelineItems(messages), [messages]);
  const turns = useMemo(() => buildTimelineTurns(blocks), [blocks]);
  const hasContent = turns.length > 0 || Boolean(stream) || busy || approvals.length > 0;

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const copyText = useCallback(async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      /* Clipboard may be unavailable in restricted contexts. */
    }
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
  }, [messages, stream, busy, approvals]);

  return (
    <>
      <section
        className="timeline"
        aria-live="polite"
        ref={scrollRef}
        onScroll={handleScroll}
      >
        <div className="timeline-inner">
          {!hasContent && (
            <div className="welcome-empty">
              <div className="welcome-head">
                <span className="welcome-logo">
                  <Icon name="brand" size={28} />
                </span>
                <div>
                  <div className="welcome-title">BugFound</div>
                  <div className="welcome-sub">
                    Policy-first bug bounty agent. Paste a policy URL or describe the target to
                    start an engagement.
                  </div>
                </div>
              </div>
              <div className="welcome-actions">
                {STARTERS.map((item) => (
                  <button
                    key={item.title}
                    type="button"
                    className="welcome-action"
                    onClick={() => onSelectStarter(item.value)}
                  >
                    <span className="welcome-action-title">{item.title}</span>
                    <span className="welcome-action-desc">{item.desc}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {hasContent && (
            <div className="message-list">
              {turns.map((turn, turnIndex) => {
                const isLast = turnIndex === turns.length - 1;
                const showStreamHere = isLast && Boolean(stream);
                const replyText = turnReplyText(turn);
                const turnCopied = copiedKey === `turn:${turn.id}`;
                const duration = turnDurationMs(turn);
                const showFooter =
                  !(isLast && busy) && (replyText.trim().length > 0 || duration !== null);
                const prompt = turn.prompt;
                const promptCopied = prompt ? copiedKey === `prompt:${prompt.id}` : false;

                return (
                  <article className="turn" key={turn.id}>
                    {prompt && (
                      <div className="user-row">
                        <div className="user-prompt-block">
                          <div className="user-line">
                            <span className="user-text">{prompt.item.text}</span>
                          </div>
                          <div className="user-prompt-actions">
                            <button
                              type="button"
                              className="user-prompt-action"
                              title={promptCopied ? "Copied" : "Copy prompt"}
                              aria-label={promptCopied ? "Copied" : "Copy prompt"}
                              onClick={() => void copyText(`prompt:${prompt.id}`, prompt.item.text)}
                            >
                              <Icon name={promptCopied ? "check" : "copy"} size={12} />
                            </button>
                            <button
                              type="button"
                              className="user-prompt-action"
                              title="Reuse prompt"
                              aria-label="Reuse prompt"
                              onClick={() => onSelectStarter(prompt.item.text)}
                            >
                              <Icon name="reuse" size={12} />
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    {turn.blocks.map((block) => {
                      if (block.type === "activity-group") {
                        return <ActivityGroup key={block.id} block={block} />;
                      }
                      if (block.isToolFailure) {
                        return (
                          <div className="turn-tool-failure" key={block.id}>
                            <Icon name="alert" size={13} />
                            <div className="turn-tool-failure-text">
                              <MessageText text={block.item.text} />
                            </div>
                          </div>
                        );
                      }
                      return (
                        <div className="assistant-md" key={block.id}>
                          <MessageText text={block.item.text} />
                        </div>
                      );
                    })}

                    {showStreamHere && (
                      <div className="assistant-md streaming">
                        <MessageText text={stream ?? ""} />
                        <span className="stream-caret" aria-hidden="true" />
                      </div>
                    )}

                    {showFooter && (
                      <div className="turn-footer">
                        {replyText.trim().length > 0 && (
                          <button
                            type="button"
                            className="turn-copy-btn"
                            title="Copy full response for this turn"
                            onClick={() => void copyText(`turn:${turn.id}`, replyText)}
                          >
                            <Icon name={turnCopied ? "check" : "copy"} size={12} />
                            <span>{turnCopied ? "Copied" : "Copy"}</span>
                          </button>
                        )}
                        {duration !== null && (
                          <span className="turn-footer-meta tabular">
                            {replyText.trim().length > 0 ? "· " : ""}
                            {formatElapsed(duration)}
                          </span>
                        )}
                      </div>
                    )}
                  </article>
                );
              })}

              {stream && turns.length === 0 && (
                <div className="assistant-md streaming">
                  <MessageText text={stream} />
                  <span className="stream-caret" aria-hidden="true" />
                </div>
              )}

              {approvals.length > 0 && (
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
          title="Jump to latest"
        >
          <Icon name="arrowDown" size={16} />
        </button>
      )}
    </>
  );
}
