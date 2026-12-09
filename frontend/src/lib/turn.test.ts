import { describe, expect, it } from "vitest";
import { turnIsElsewhere, turnShowsActivity, visibleStream } from "./turn";

describe("turnIsElsewhere", () => {
  it("is false while idle", () => {
    expect(turnIsElsewhere({ busy: false, activeSession: "a" }, "b")).toBe(false);
  });

  it("is false for the visible session", () => {
    expect(turnIsElsewhere({ busy: true, activeSession: "a" }, "a")).toBe(false);
  });

  it("is true for another session", () => {
    expect(turnIsElsewhere({ busy: true, activeSession: "a" }, "b")).toBe(true);
  });

  it("is false when no session is attributed (engagement summary)", () => {
    expect(turnIsElsewhere({ busy: true, activeSession: null }, "b")).toBe(false);
  });
});

describe("turnShowsActivity", () => {
  it("shows the indicator only for the running conversation", () => {
    const status = { busy: true, activeSession: "a" };
    expect(turnShowsActivity(status, "a")).toBe(true);
    expect(turnShowsActivity(status, "b")).toBe(false);
  });

  it("shows nothing when idle", () => {
    expect(turnShowsActivity({ busy: false, activeSession: null }, "a")).toBe(false);
  });
});

describe("visibleStream", () => {
  const stream = { sessionId: "a", text: "partial answer" };

  it("returns text for the owning session", () => {
    expect(visibleStream(stream, "a")).toBe("partial answer");
  });

  it("never leaks text into another conversation", () => {
    expect(visibleStream(stream, "b")).toBeNull();
    expect(visibleStream(stream, null)).toBeNull();
  });

  it("returns null with no stream", () => {
    expect(visibleStream(null, "a")).toBeNull();
  });
});
