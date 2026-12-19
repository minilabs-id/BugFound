import type { TimelineItem } from "./types";
import { isToolFailureText } from "./runtimeEvents";

export interface ActivityGroupBlock {
  type: "activity-group";
  id: string;
  items: TimelineItem[];
  channels: string[];
  timeRange: string | null;
}

export interface MessageBlock {
  type: "message";
  id: string;
  item: TimelineItem;
  isToolFailure: boolean;
}

export type TimelineBlock = ActivityGroupBlock | MessageBlock;

/** One conversation turn: an optional user prompt followed by activity + replies. */
export interface TimelineTurn {
  id: string;
  prompt: MessageBlock | null;
  blocks: TimelineBlock[];
}

export type MarkdownBlock =
  | { type: "code"; lang: string; content: string }
  | { type: "heading"; level: 1 | 2 | 3; text: string }
  | { type: "ul"; items: string[] }
  | { type: "ol"; items: string[] }
  | { type: "blockquote"; lines: string[] }
  | { type: "paragraph"; text: string };

/** Formats an ISO timestamp into a concise tabular HH:MM local time string. */
export function formatMessageTime(ts: string | null | undefined): string | null {
  if (!ts) return null;
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return null;
  // Built from the date parts directly: `toLocaleTimeString` separators are
  // locale-dependent (id-ID renders "21.18" instead of "21:18").
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  return `${hours}:${minutes}`;
}

function extractActivityChannel(meta: string | null): string | null {
  if (!meta) return null;
  const parts = meta
    .split("·")
    .map((part) => part.trim())
    .filter(Boolean);
  if (parts.length === 0) return null;
  return parts[parts.length - 1];
}

function formatTimeRange(items: TimelineItem[]): string | null {
  const times = items.map((item) => formatMessageTime(item.ts)).filter((t): t is string => Boolean(t));
  if (times.length === 0) return null;
  const first = times[0];
  const last = times[times.length - 1];
  return first === last ? first : `${first}–${last}`;
}

/**
 * Transforms raw TimelineItem[] into conversation blocks. Consecutive activity
 * items collapse into one compact strip chip (Minicode-style) that expands on
 * demand; internal system messages are always omitted.
 */
export function groupTimelineItems(items: TimelineItem[]): TimelineBlock[] {
  const blocks: TimelineBlock[] = [];
  let activityBuffer: TimelineItem[] = [];

  const flushActivities = () => {
    if (activityBuffer.length === 0) return;
    const channelSet = new Set<string>();
    for (const entry of activityBuffer) {
      const ch = extractActivityChannel(entry.meta);
      if (ch) channelSet.add(ch);
    }
    blocks.push({
      type: "activity-group",
      id: `act-group-${activityBuffer[0].id}`,
      items: activityBuffer,
      channels: [...channelSet],
      timeRange: formatTimeRange(activityBuffer),
    });
    activityBuffer = [];
  };

  for (const item of items) {
    if (item.kind === "system" || item.role === "system") {
      continue;
    }
    if (item.kind === "activity") {
      activityBuffer.push(item);
      continue;
    }
    flushActivities();
    blocks.push({
      type: "message",
      id: item.id,
      item,
      isToolFailure: item.kind !== "user" && isToolFailureText(item.text),
    });
  }

  flushActivities();
  return blocks;
}

/**
 * Splits flat blocks into turns at each user message so the transcript can
 * render prompt, activity strip, reply, and turn footer as one unit.
 */
export function buildTimelineTurns(blocks: TimelineBlock[]): TimelineTurn[] {
  const turns: TimelineTurn[] = [];
  let current: TimelineTurn | null = null;

  for (const block of blocks) {
    const isUserPrompt =
      block.type === "message" && !block.isToolFailure && block.item.kind === "user";
    if (isUserPrompt) {
      current = { id: `turn-${block.id}`, prompt: block, blocks: [] };
      turns.push(current);
      continue;
    }
    if (!current) {
      current = { id: `turn-lead-${turns.length}`, prompt: null, blocks: [] };
      turns.push(current);
    }
    current.blocks.push(block);
  }

  return turns;
}

/** Wall-clock duration of one turn, from its first to its last timestamped item. */
export function turnDurationMs(turn: TimelineTurn): number | null {
  const stamps: string[] = [];
  if (turn.prompt?.item.ts) stamps.push(turn.prompt.item.ts);
  for (const block of turn.blocks) {
    if (block.type === "message") {
      if (block.item.ts) stamps.push(block.item.ts);
    } else {
      for (const item of block.items) {
        if (item.ts) stamps.push(item.ts);
      }
    }
  }
  const times = stamps.map((stamp) => Date.parse(stamp)).filter(Number.isFinite);
  if (times.length < 2) return null;
  const first = times[0];
  const last = times[times.length - 1];
  return last >= first ? last - first : null;
}

/**
 * Dependency-free block Markdown parser supporting fenced code blocks, headings (#/##/###),
 * unordered/ordered lists, blockquotes (>), and clean paragraphs.
 */
export function parseMarkdownBlocks(raw: string): MarkdownBlock[] {
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const blocks: MarkdownBlock[] = [];

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block (```lang ... ```)
    const fenceMatch = trimmed.match(/^```([a-zA-Z0-9_+-]*)\s*$/);
    if (fenceMatch) {
      const lang = fenceMatch[1] || "text";
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length && lines[i].trim().startsWith("```")) {
        i += 1;
      }
      blocks.push({ type: "code", lang, content: codeLines.join("\n") });
      continue;
    }

    // Headings (#, ##, ###)
    const headingMatch = trimmed.match(/^(#{1,3})\s+(.+)$/);
    if (headingMatch) {
      blocks.push({
        type: "heading",
        level: headingMatch[1].length as 1 | 2 | 3,
        text: headingMatch[2].trim(),
      });
      i += 1;
      continue;
    }

    // Blockquote (> ...)
    if (/^>\s?/.test(trimmed)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^>\s?/.test(lines[i].trim())) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      blocks.push({ type: "blockquote", lines: quoteLines });
      continue;
    }

    // Unordered list (- or *)
    if (/^[-*]\s+/.test(trimmed)) {
      const listItems: string[] = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
        listItems.push(lines[i].trim().replace(/^[-*]\s+/, ""));
        i += 1;
      }
      blocks.push({ type: "ul", items: listItems });
      continue;
    }

    // Ordered list (1. 2. ...)
    if (/^\d+\.\s+/.test(trimmed)) {
      const listItems: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        listItems.push(lines[i].trim().replace(/^\d+\.\s+/, ""));
        i += 1;
      }
      blocks.push({ type: "ol", items: listItems });
      continue;
    }

    // Paragraph (collect consecutive plain text lines until blank or block start)
    const paraLines: string[] = [];
    while (i < lines.length) {
      const current = lines[i].trim();
      if (
        !current ||
        /^```/.test(current) ||
        /^#{1,3}\s+/.test(current) ||
        /^>\s?/.test(current) ||
        /^[-*]\s+/.test(current) ||
        /^\d+\.\s+/.test(current)
      ) {
        break;
      }
      paraLines.push(current);
      i += 1;
    }
    blocks.push({ type: "paragraph", text: paraLines.join(" ") });
  }

  return blocks;
}

/** Returns true when a scroll container is within `threshold` px of the bottom. */
export function isNearBottom(params: {
  scrollHeight: number;
  scrollTop: number;
  clientHeight: number;
  threshold?: number;
}): boolean {
  const threshold = params.threshold ?? 80;
  return params.scrollHeight - params.scrollTop - params.clientHeight <= threshold;
}
