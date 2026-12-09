import { describe, expect, it } from "vitest";
import { parseInline, parseMarkdown } from "./markdown";

describe("parseMarkdown", () => {
  it("keeps a fenced block intact, including blank lines", () => {
    const blocks = parseMarkdown("before\n```python\nx = 1\n\ny = 2\n```\nafter");
    expect(blocks).toEqual([
      { type: "p", text: "before" },
      { type: "code", lang: "python", text: "x = 1\n\ny = 2" },
      { type: "p", text: "after" },
    ]);
  });

  it("treats an unterminated fence as code to the end (streaming reply)", () => {
    const blocks = parseMarkdown("see:\n```http\nGET / HTTP/1.1");
    expect(blocks).toEqual([
      { type: "p", text: "see:" },
      { type: "code", lang: "http", text: "GET / HTTP/1.1" },
    ]);
  });

  it("does not mistake inline backticks for a fence", () => {
    const blocks = parseMarkdown("run `curl -v` first");
    expect(blocks).toEqual([{ type: "p", text: "run `curl -v` first" }]);
  });

  it("groups bullets and numbered items separately", () => {
    const blocks = parseMarkdown("- one\n- two\n1. first\n2. second");
    expect(blocks).toEqual([
      { type: "ul", items: ["one", "two"] },
      { type: "ol", items: ["first", "second"] },
    ]);
  });

  it("reads headings of each level, quotes and rules", () => {
    const blocks = parseMarkdown("## Title\n> quoted\n---");
    expect(blocks).toEqual([
      { type: "heading", level: 2, text: "Title" },
      { type: "quote", text: "quoted" },
      { type: "hr" },
    ]);
  });

  it("normalizes CRLF input", () => {
    expect(parseMarkdown("a\r\nb")).toEqual([
      { type: "p", text: "a" },
      { type: "p", text: "b" },
    ]);
  });
});

describe("parseInline", () => {
  it("splits code, bold and links", () => {
    expect(parseInline("use `id` and **bold** see [docs](https://x.test)")).toEqual([
      { type: "text", text: "use " },
      { type: "code", text: "id" },
      { type: "text", text: " and " },
      { type: "strong", text: "bold" },
      { type: "text", text: " see " },
      { type: "link", text: "docs", href: "https://x.test" },
    ]);
  });

  it("leaves globs and snake_case alone", () => {
    expect(parseInline("ls *.log and user_id")).toEqual([
      { type: "text", text: "ls *.log and user_id" },
    ]);
  });
});
