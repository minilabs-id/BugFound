import type { TimelineItem } from "./types";
import { isToolFailureText } from "./runtimeEvents";

export interface ActivityGroupBlock {
  type: "activity-group";
  id: string;
  items: TimelineItem[];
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

/** Friendly noun for a raw activity channel/tool name. */
export function humanizeActivityChannel(raw: string | null): string {
  if (!raw) return "Event";
  const key = raw.toLowerCase().replace(/[\s-]+/g, "_");
  const exact: Record<string, string> = {
    http_request: "HTTP",
    http_probe: "HTTP",
    http_fuzz: "HTTP fuzz",
    http_diff: "HTTP diff",
    browser: "Browser",
    chrome_mcp: "Browser",
    shell_exec: "Shell",
    dns: "DNS",
    dns_lookup: "DNS",
    dns_resolve: "DNS",
    port_scan: "Port scan",
    subdomain_enum: "Subdomain enum",
    content_discovery: "Content discovery",
    active_scan: "Active scan",
    vuln_scan: "Vulnerability scan",
    fs_read: "File read",
    read_file: "File read",
    fs_write: "File write",
    write_file: "File write",
    validate_finding: "Validation",
    validate_poc: "Validation",
    save_finding: "Finding",
    save_artifact: "Artifact",
    report_writer: "Report",
    program_brief: "Program brief",
    session_scope: "Scope",
    knowledge_lookup: "Knowledge",
    decode: "Decode",
    hash_util: "Hash",
    jwt_decode: "JWT decode",
    payload_forge: "Payload forge",
    sequencer: "Sequencer",
    collaborator: "OOB collaborator",
    event: "Event",
    step: "Step",
    tool: "Tool",
    scope: "Scope",
  };
  if (exact[key]) return exact[key];
  return key
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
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
 * demand; the leading agent system prompt is omitted, later system notices
 * are kept so the transcript does not lose operational context.
 */
export function groupTimelineItems(items: TimelineItem[]): TimelineBlock[] {
  const blocks: TimelineBlock[] = [];
  let activityBuffer: TimelineItem[] = [];

  const flushActivities = () => {
    if (activityBuffer.length === 0) return;
    blocks.push({
      type: "activity-group",
      id: `act-group-${activityBuffer[0].id}`,
      items: activityBuffer,
      timeRange: formatTimeRange(activityBuffer),
    });
    activityBuffer = [];
  };

  let skippedSystemPrompt = false;
  for (const item of items) {
    if (item.kind === "system" || item.role === "system") {
      // The first system row is the agent's own prompt, not conversation.
      // Later system rows (compaction summaries, runtime notices) stay visible.
      if (!skippedSystemPrompt) {
        skippedSystemPrompt = true;
        continue;
      }
      flushActivities();
      blocks.push({ type: "message", id: item.id, item, isToolFailure: false });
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

export interface TurnDuration {
  ms: number;
  /** True when some turn items have no timestamp, so the span is a lower bound. */
  approximate: boolean;
}

/** Wall-clock duration of one turn, from its first to its last timestamped item. */
export function turnDurationMs(turn: TimelineTurn): TurnDuration | null {
  const times: number[] = [];
  let missingTimestamp = false;
  const add = (stamp: string | null | undefined) => {
    if (!stamp) {
      missingTimestamp = true;
      return;
    }
    const parsed = Date.parse(stamp);
    if (Number.isFinite(parsed)) times.push(parsed);
    else missingTimestamp = true;
  };
  add(turn.prompt?.item.ts);
  for (const block of turn.blocks) {
    if (block.type === "message") {
      add(block.item.ts);
    } else {
      for (const item of block.items) add(item.ts);
    }
  }
  if (times.length < 2) return null;
  const first = times[0];
  const last = times[times.length - 1];
  return last >= first ? { ms: last - first, approximate: missingTimestamp } : null;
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
