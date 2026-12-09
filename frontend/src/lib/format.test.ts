import { describe, expect, it } from "vitest";
import {
  formatDuration,
  formatTime,
  formatTokens,
  looksLikeTargetUrl,
  shortId,
  summarizeError,
} from "./format";

describe("formatTokens", () => {
  it("has no value while the context is unknown", () => {
    expect(formatTokens(null)).toBe("—");
    expect(formatTokens(undefined)).toBe("—");
  });

  it("keeps small counts as plain numbers", () => {
    expect(formatTokens(0)).toBe("0");
    expect(formatTokens(950)).toBe("950");
  });

  it("shortens thousands with K", () => {
    expect(formatTokens(1_000)).toBe("1K");
    expect(formatTokens(23_400)).toBe("23K");
    expect(formatTokens(999_499)).toBe("999K");
  });

  it("shortens millions with M", () => {
    expect(formatTokens(1_000_000)).toBe("1M");
    expect(formatTokens(1_240_000)).toBe("1.2M");
    expect(formatTokens(23_000_000)).toBe("23M");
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
    expect(looksLikeTargetUrl("https://a")).toBe(false);
    expect(looksLikeTargetUrl("https://")).toBe(false);
  });

  it("accepts a local lab target", () => {
    expect(looksLikeTargetUrl("http://localhost:3000")).toBe(true);
    expect(looksLikeTargetUrl("http://127.0.0.1:8080/app")).toBe(true);
    expect(looksLikeTargetUrl("http://[::1]:8080")).toBe(true);
  });
});

describe("formatTime", () => {
  it("is empty for absent or invalid timestamps", () => {
    expect(formatTime(null)).toBe("");
    expect(formatTime("not-a-date")).toBe("");
  });

  it("shows only the time for today", () => {
    const now = new Date();
    const label = formatTime(now.toISOString());
    expect(label).toMatch(/\d{1,2}:\d{2}/);
    expect(label).not.toMatch(/[A-Za-z]{3}/);
  });

  it("adds the date for another day", () => {
    const past = new Date(Date.now() - 6 * 24 * 3600 * 1000).toISOString();
    expect(formatTime(past)).toMatch(/\d{1,2}:\d{2}$/);
    expect(formatTime(past).length).toBeGreaterThan(5);
  });
});

describe("formatDuration", () => {
  it("formats seconds, minutes and hours", () => {
    expect(formatDuration(48_000)).toBe("48s");
    expect(formatDuration(192_000)).toBe("3m 12s");
    expect(formatDuration(3_840_000)).toBe("1h 04m");
  });

  it("is empty for nonsense input", () => {
    expect(formatDuration(-1)).toBe("");
    expect(formatDuration(Number.NaN)).toBe("");
  });
});

describe("summarizeError", () => {
  it("keeps the first line and caps the length", () => {
    expect(summarizeError("boom\nstack trace")).toBe("boom");
    expect(summarizeError("x".repeat(200)).endsWith("…")).toBe(true);
    expect(summarizeError("x".repeat(200)).length).toBe(121);
  });
});

describe("shortId", () => {
  it("keeps eight characters", () => {
    expect(shortId("0123456789abcdef")).toBe("01234567");
    expect(shortId("abc")).toBe("abc");
  });
});