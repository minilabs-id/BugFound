import { describe, expect, it } from "vitest";
import { formatBudget, formatCount, looksLikeTargetUrl } from "./format";

describe("format helpers", () => {
  it("groups large counters", () => {
    expect(formatCount(1234567)).toBe("1,234,567");
  });

  it("renders unlimited budgets", () => {
    expect(formatBudget(0)).toBe("unlimited");
    expect(formatBudget(20)).toBe("20");
  });
});

describe("looksLikeTargetUrl", () => {
  it("accepts a bare target URL", () => {
    expect(looksLikeTargetUrl("https://example.com")).toBe(true);
    expect(looksLikeTargetUrl("  http://example.com/program?x=1 ")).toBe(true);
  });

  it("rejects prose that merely mentions a URL", () => {
    expect(looksLikeTargetUrl("scan https://example.com for XSS")).toBe(false);
    expect(looksLikeTargetUrl("report the last finding")).toBe(false);
    expect(looksLikeTargetUrl("")).toBe(false);
  });

  it("rejects non-http schemes and hostless input", () => {
    expect(looksLikeTargetUrl("ftp://example.com")).toBe(false);
    expect(looksLikeTargetUrl("https://localhost")).toBe(false);
  });
});
