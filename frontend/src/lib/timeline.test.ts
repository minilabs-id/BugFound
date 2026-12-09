import { describe, expect, it } from "vitest";
import { echoItem, mergeEchoes } from "./timeline";
import type { TimelineItem } from "./types";

function item(id: string, kind: string, text: string): TimelineItem {
  return { id, kind, role: kind, text, ts: null, meta: null };
}

describe("mergeEchoes", () => {
  it("returns history untouched when there is nothing pending", () => {
    const history = [item("1", "user", "hi")];
    expect(mergeEchoes(history, [])).toBe(history);
  });

  it("appends an echo the history does not contain yet", () => {
    const merged = mergeEchoes([item("1", "user", "hi")], [item("e", "user", "second")]);
    expect(merged.map((entry) => entry.text)).toEqual(["hi", "second"]);
  });

  it("drops an echo once the store has written it", () => {
    const merged = mergeEchoes(
      [item("1", "user", "hi"), item("2", "user", "second")],
      [item("e", "user", "second")],
    );
    expect(merged.map((entry) => entry.id)).toEqual(["1", "2"]);
  });

  it("keeps a steer separate from an identical user message", () => {
    const merged = mergeEchoes([item("1", "user", "focus auth")], [item("e", "steer", "focus auth")]);
    expect(merged).toHaveLength(2);
  });
});

describe("echoItem", () => {
  it("produces a distinct id per call", () => {
    const first = echoItem("user", "same text");
    const second = echoItem("user", "same text");
    expect(first.id).not.toBe(second.id);
    expect(first.kind).toBe("user");
  });
});
