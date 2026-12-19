import { describe, expect, it } from "vitest";
import {
  buildTimelineTurns,
  formatMessageTime,
  groupTimelineItems,
  isNearBottom,
  parseMarkdownBlocks,
  turnDurationMs,
} from "./timelineBlocks";
import type { TimelineItem } from "./types";

const SAMPLE_ITEMS: TimelineItem[] = [
  { id: "m1", kind: "user", role: "user", text: "Check /v2/invoices", ts: "2026-12-09T14:10:04Z", meta: null },
  { id: "a1", kind: "activity", role: "event", text: "scope_import · parsed 2 hosts", ts: "2026-12-09T14:10:06Z", meta: "info · scope" },
  { id: "a2", kind: "activity", role: "event", text: "http_probe · GET /v2/invoices -> 200", ts: "2026-12-09T14:14:22Z", meta: "info · tool" },
  { id: "m2", kind: "assistant", role: "assistant", text: "Verified IDOR on invoice_id.", ts: "2026-12-09T14:18:10Z", meta: null },
];

describe("timelineBlocks helpers", () => {
  it("always groups consecutive activity items into one collapsible strip", () => {
    const blocks = groupTimelineItems(SAMPLE_ITEMS);
    expect(blocks.map((b) => b.type)).toEqual(["message", "activity-group", "message"]);
    const group = blocks[1];
    expect(group.type).toBe("activity-group");
    if (group.type === "activity-group") {
      expect(group.items).toHaveLength(2);
      expect(group.timeRange).toBeTruthy();
    }
  });

  it("omits the leading system prompt but keeps later system notices", () => {
    const withSystem: TimelineItem[] = [
      { id: "sys1", kind: "system", role: "system", text: "Internal system prompt", ts: null, meta: null },
      ...SAMPLE_ITEMS,
      { id: "sys2", kind: "system", role: "system", text: "Context compacted", ts: null, meta: null },
    ];
    expect(groupTimelineItems(withSystem).map((b) => b.id)).toEqual([
      "m1",
      "act-group-a1",
      "m2",
      "sys2",
    ]);
  });

  it("splits blocks into turns at user prompts", () => {
    const blocks = groupTimelineItems([
      ...SAMPLE_ITEMS,
      { id: "m3", kind: "user", role: "user", text: "Re-test with another id", ts: null, meta: null },
      { id: "m4", kind: "assistant", role: "assistant", text: "Confirmed.", ts: null, meta: null },
    ]);
    const turns = buildTimelineTurns(blocks);
    expect(turns).toHaveLength(2);
    expect(turns[0]?.prompt?.id).toBe("m1");
    expect(turns[0]?.blocks.map((b) => b.id)).toEqual(["act-group-a1", "m2"]);
    expect(turns[1]?.prompt?.id).toBe("m3");
    expect(turns[1]?.blocks.map((b) => b.id)).toEqual(["m4"]);
  });

  it("computes a turn duration and marks missing timestamps as approximate", () => {
    const turns = buildTimelineTurns(groupTimelineItems(SAMPLE_ITEMS));
    expect(turnDurationMs(turns[0]!)).toEqual({ ms: 8 * 60 * 1000 + 6 * 1000, approximate: false });
    const withMissing = buildTimelineTurns(
      groupTimelineItems([
        ...SAMPLE_ITEMS,
        { id: "m3", kind: "assistant", role: "assistant", text: "No timestamp", ts: null, meta: null },
      ]),
    );
    expect(turnDurationMs(withMissing[0]!)?.approximate).toBe(true);
    expect(
      turnDurationMs({
        id: "turn-empty",
        prompt: null,
        blocks: [],
      }),
    ).toBeNull();
  });

  it("keeps leading assistant output in an unprompted turn", () => {
    const turns = buildTimelineTurns(
      groupTimelineItems([
        { id: "lead", kind: "assistant", role: "assistant", text: "Resumed output.", ts: null, meta: null },
      ]),
    );
    expect(turns).toHaveLength(1);
    expect(turns[0]?.prompt).toBeNull();
    expect(turns[0]?.blocks).toHaveLength(1);
  });

  it("parses fenced code blocks, headings, lists, blockquotes, and paragraphs", () => {
    const md = [
      "## Summary",
      "Found an **IDOR** issue.",
      "",
      "```http",
      "GET /v2/invoices/1042 HTTP/1.1",
      "Host: api.acme-lab.example",
      "```",
      "",
      "- First item",
      "- Second item",
      "",
      "1. Step one",
      "2. Step two",
      "",
      "> Scope stays strictly read-only.",
    ].join("\n");

    const blocks = parseMarkdownBlocks(md);
    expect(blocks.map((b) => b.type)).toEqual([
      "heading",
      "paragraph",
      "code",
      "ul",
      "ol",
      "blockquote",
    ]);
    expect(blocks[2]).toEqual({
      type: "code",
      lang: "http",
      content: "GET /v2/invoices/1042 HTTP/1.1\nHost: api.acme-lab.example",
    });
    expect(blocks[3]).toEqual({ type: "ul", items: ["First item", "Second item"] });
    expect(blocks[4]).toEqual({ type: "ol", items: ["Step one", "Step two"] });
    expect(blocks[5]).toEqual({ type: "blockquote", lines: ["Scope stays strictly read-only."] });
  });

  it("formats valid timestamps and returns null for missing/invalid ones", () => {
    expect(formatMessageTime(null)).toBeNull();
    expect(formatMessageTime("not-a-date")).toBeNull();
    expect(formatMessageTime("2026-12-09T14:18:10Z")).toMatch(/^\d{2}:\d{2}$/);
  });

  it("checks smart stick-to-bottom threshold accurately", () => {
    expect(isNearBottom({ scrollHeight: 1000, scrollTop: 550, clientHeight: 400 })).toBe(true);
    expect(isNearBottom({ scrollHeight: 1000, scrollTop: 400, clientHeight: 400 })).toBe(false);
  });
});
