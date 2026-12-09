/**
 * Dependency-free block parser for the agent's markdown-ish replies.
 *
 * Deliberately narrow: fenced code, headings, lists, quotes, rules, and inline
 * code / bold / links. Single-asterisk italics and underscore emphasis are left
 * out on purpose, because agent output is full of shell globs, SQL `*`, and
 * `snake_case` identifiers that would otherwise be re-styled as emphasis.
 *
 * The parser never sees a closing fence while a reply is still streaming, so an
 * unterminated fence is treated as a code block running to the end of the text.
 */

export interface InlineText {
  type: "text";
  text: string;
}
export interface InlineCode {
  type: "code";
  text: string;
}
export interface InlineStrong {
  type: "strong";
  text: string;
}
export interface InlineLink {
  type: "link";
  text: string;
  href: string;
}
export type Inline = InlineText | InlineCode | InlineStrong | InlineLink;

export type Block =
  | { type: "code"; lang: string; text: string }
  | { type: "heading"; level: number; text: string }
  | { type: "p"; text: string }
  | { type: "ul"; items: string[] }
  | { type: "ol"; items: string[] }
  | { type: "quote"; text: string }
  | { type: "hr" };

const FENCE = /^```\s*([\w+#.-]*)\s*$/;
const HEADING = /^(#{1,6})\s+(.*)$/;
const RULE = /^(-{3,}|\*{3,}|_{3,})$/;
const BULLET = /^[-*+]\s+(.*)$/;
const ORDERED = /^\d+[.)]\s+(.*)$/;
const QUOTE = /^>\s?(.*)$/;

/** Split a reply into renderable blocks. Line structure is preserved. */
export function parseMarkdown(source: string): Block[] {
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  const blocks: Block[] = [];
  let index = 0;

  while (index < lines.length) {
    const line = lines[index];
    const trimmed = line.trim();

    if (!trimmed) {
      index += 1;
      continue;
    }

    const fence = FENCE.exec(trimmed);
    if (fence) {
      const body: string[] = [];
      index += 1;
      while (index < lines.length && !/^```\s*$/.test(lines[index].trim())) {
        body.push(lines[index]);
        index += 1;
      }
      // Skip the closing fence when there is one; a streamed half-answer simply
      // ends without it and still renders.
      if (index < lines.length) index += 1;
      blocks.push({ type: "code", lang: fence[1] ?? "", text: body.join("\n") });
      continue;
    }

    if (RULE.test(trimmed)) {
      blocks.push({ type: "hr" });
      index += 1;
      continue;
    }

    const heading = HEADING.exec(trimmed);
    if (heading) {
      blocks.push({ type: "heading", level: heading[1].length, text: heading[2] });
      index += 1;
      continue;
    }

    if (QUOTE.test(trimmed)) {
      const body: string[] = [];
      while (index < lines.length) {
        const quote = QUOTE.exec(lines[index].trim());
        if (!quote) break;
        body.push(quote[1]);
        index += 1;
      }
      blocks.push({ type: "quote", text: body.join(" ") });
      continue;
    }

    if (BULLET.test(trimmed)) {
      const items: string[] = [];
      while (index < lines.length) {
        const bullet = BULLET.exec(lines[index].trim());
        if (!bullet) break;
        items.push(bullet[1]);
        index += 1;
      }
      blocks.push({ type: "ul", items });
      continue;
    }

    if (ORDERED.test(trimmed)) {
      const items: string[] = [];
      while (index < lines.length) {
        const ordered = ORDERED.exec(lines[index].trim());
        if (!ordered) break;
        items.push(ordered[1]);
        index += 1;
      }
      blocks.push({ type: "ol", items });
      continue;
    }

    blocks.push({ type: "p", text: trimmed });
    index += 1;
  }

  return blocks;
}

/* Created per call: a shared global regex carries `lastIndex` between calls,
   which silently truncates a line if two parses ever interleave. */
const INLINE_PATTERN =
  /`([^`\n]+)`|\*\*([^*\n]+)\*\*|\[([^\]\n]+)\]\(([^)\s]+)\)/g;

/** Tokenize one line into text, inline code, bold, and link runs. */
export function parseInline(text: string): Inline[] {
  const out: Inline[] = [];
  const pattern = new RegExp(INLINE_PATTERN.source, "g");
  let cursor = 0;

  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    if (match.index > cursor) {
      out.push({ type: "text", text: text.slice(cursor, match.index) });
    }
    if (match[1] !== undefined) {
      out.push({ type: "code", text: match[1] });
    } else if (match[2] !== undefined) {
      out.push({ type: "strong", text: match[2] });
    } else {
      out.push({ type: "link", text: match[3], href: match[4] });
    }
    cursor = match.index + match[0].length;
  }

  if (cursor < text.length) {
    out.push({ type: "text", text: text.slice(cursor) });
  }
  return out;
}
