import { describe, expect, it } from "vitest";
import { WebRuntime, isTargetAllowedByScope, redactEvidenceText } from "./webRuntime";
import type { RuntimeEvent } from "./types";

describe("WebRuntime two-stage bug bounty harness", () => {
  it("starts new sessions unlocked with no global dummy scope leak", async () => {
    const rt = new WebRuntime({ streamDelayMs: 0, persist: false });
    const snapshot = await rt.appReady();
    expect(snapshot.settings.scope?.inScope ?? []).toEqual([]);
    expect(snapshot.settings.scope?.outOfScope ?? []).toEqual([]);

    const sessionId = await rt.sessionCreate();
    const profile = await rt.sessionProfileGet(sessionId);
    expect(profile.scopeStatus).toBe("unlocked");
    expect(profile.phase).toBe("intake");
    expect(profile.inScope).toEqual([]);
    expect(profile.tlpLabel).toBe("TLP:RED");
  });

  it("welcomes discussing https://security.cake.com/ in Stage 1 and extracts draft scope without refusing", async () => {
    const rt = new WebRuntime({ streamDelayMs: 0, persist: false });
    const events: RuntimeEvent[] = [];

    await rt.runtimeChat(
      "Kita diskusi dulu bro, saya mau ikut event bug bounty https://security.cake.com/",
      (evt) => events.push(evt),
    );

    const started = events.find(
      (evt): evt is Extract<RuntimeEvent, { kind: "started" }> => evt.kind === "started",
    );
    const finished = events.find(
      (evt): evt is Extract<RuntimeEvent, { kind: "finished" }> => evt.kind === "finished",
    );

    expect(started?.sessionId).toBeTruthy();
    expect(finished?.text).toBeTruthy();
    expect(finished?.text.toLowerCase()).not.toContain("acme-lab.example");
    expect(finished?.text.toLowerCase()).not.toContain("di luar skop");

    const profile = await rt.sessionProfileGet(started!.sessionId);
    expect(profile.scopeStatus).toBe("unlocked");
    expect(profile.programName).toContain("CAKE.com");
    expect(profile.inScope).toContain("*.clockify.me");
    expect(profile.inScope).toContain("*.cake.com");
    expect(profile.tlpLabel).toBe("TLP:RED");
  });

  it("enforces fail-closed replay while unlocked, then scoped replay, exclusion-wins, diffing, and Evidence Vault", async () => {
    const rt = new WebRuntime({ streamDelayMs: 0, persist: false });
    const sessionId = await rt.sessionCreate();

    await rt.sessionImportBrief(sessionId, { url: "https://security.cake.com/" });
    await rt.sessionProfileSave(sessionId, {
      outOfScope: ["status.clockify.me"],
      allowedMethods: ["GET", "HEAD"],
    });

    // Fail closed while unlocked
    await expect(
      rt.evidenceReplay(sessionId, {
        method: "GET",
        url: "https://app.clockify.me/api/v1/workspaces",
        headers: {},
      }),
    ).rejects.toThrow(/Lock this session's Scope/i);

    // Lock scope
    const locked = await rt.sessionScopeLock(sessionId, true);
    expect(locked.scopeStatus).toBe("locked");
    expect(locked.phase).toBe("recon");

    // Exclusion-wins check
    await expect(
      rt.evidenceReplay(sessionId, {
        method: "GET",
        url: "https://status.clockify.me/health",
        headers: {},
      }),
    ).rejects.toThrow(/exclusion/i);

    // Disallowed method check
    await expect(
      rt.evidenceReplay(sessionId, {
        method: "DELETE",
        url: "https://app.clockify.me/api/v1/workspaces",
        headers: {},
      }),
    ).rejects.toThrow(/not permitted/i);

    // Private/loopback SSRF block
    expect(
      isTargetAllowedByScope("http://127.0.0.1:8080/admin", ["*.clockify.me"], []).allowed,
    ).toBe(false);

    // Authorized baseline replay with secret header redaction
    const baseRes = await rt.evidenceReplay(sessionId, {
      method: "GET",
      url: "https://app.clockify.me/api/v1/workspaces",
      headers: { Authorization: "Bearer super-secret-token-123" },
    });
    expect(baseRes.capture.statusCode).toBe(200);
    expect(baseRes.capture.requestRedacted).toContain("Bearer [REDACTED]");
    expect(baseRes.capture.requestRedacted).not.toContain("super-secret-token-123");
    expect(baseRes.capture.sha256Digest.length).toBeGreaterThanOrEqual(32);

    // Differential replay against baseline
    const diffRes = await rt.evidenceReplay(sessionId, {
      baselineCaptureId: baseRes.capture.id,
      method: "GET",
      url: "https://app.clockify.me/api/v1/admin",
      headers: {},
    });
    expect(diffRes.capture.statusCode).toBe(403);
    expect(diffRes.diff).not.toBeNull();
    expect(diffRes.diff?.statusA).toBe(200);
    expect(diffRes.diff?.statusB).toBe(403);
    expect(diffRes.diff?.signals.some((s) => s.includes("200 -> 403"))).toBe(true);

    // Evidence Vault & dynamic TLP:RED report
    const captures = await rt.evidenceList(sessionId);
    expect(captures.length).toBe(2);
    const report = await rt.reportRead(sessionId);
    expect(report.text).toContain("TLP:RED");
    expect(report.text).toContain("CAKE.com Bug Bounty Program");
    expect(report.text).toContain(diffRes.capture.id);

    // Unlock pauses harness
    const unlocked = await rt.sessionScopeLock(sessionId, false);
    expect(unlocked.scopeStatus).toBe("unlocked");
    expect(unlocked.runStatus).toBe("paused");
  });

  it("redacts API keys, bearer tokens, cookies, and canaries", () => {
    const raw = [
      "Authorization: Bearer tok_secret_999",
      "Cookie: session=abc123",
      "X-Canary: bf-canary-1234-abcd",
      "Key: sk-or-v1-1234567890abcdef123456",
    ].join("\n");
    const clean = redactEvidenceText(raw);
    expect(clean).not.toContain("tok_secret_999");
    expect(clean).not.toContain("session=abc123");
    expect(clean).not.toContain("bf-canary-1234-abcd");
    expect(clean).not.toContain("sk-or-v1-");
  });
});
