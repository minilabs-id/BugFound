import test from "node:test";
import assert from "node:assert/strict";
import { WebRuntime } from "../frontend/src/lib/webRuntime";
import type { RuntimeEvent } from "../frontend/src/lib/types";

test("appReady returns seeded sessions, findings, and pending approvals", async () => {
  const runtime = new WebRuntime({ streamDelayMs: 0 });
  const snapshot = await runtime.appReady();

  assert.equal(snapshot.product, "BugFound");
  assert.equal(snapshot.status, "ok");
  assert.ok(snapshot.sessions.length >= 2);

  const primaryId = snapshot.sessions[0].id;
  const history = await runtime.sessionHistory(primaryId);
  const findings = await runtime.findingsList(primaryId);
  const approvals = await runtime.pendingApprovals();
  const report = await runtime.reportRead(primaryId);

  assert.ok(history.some((item) => item.kind === "user"));
  assert.ok(history.some((item) => item.kind === "activity"));
  assert.ok(findings.length >= 1);
  assert.ok(approvals.length >= 1);
  assert.match(report.text, /BugFound Engagement Report/);
});

test("sessionCreate and sessionDelete manage session lifecycle", async () => {
  const runtime = new WebRuntime({ streamDelayMs: 0 });
  const id = await runtime.sessionCreate();
  const afterCreate = await runtime.sessionsList();
  assert.ok(afterCreate.some((s) => s.id === id));

  await runtime.sessionDelete(id);
  const afterDelete = await runtime.sessionsList();
  assert.equal(afterDelete.some((s) => s.id === id), false);
});

test("runtimeChatSend streams deltas, persists history, and increments budget", async () => {
  const runtime = new WebRuntime({ streamDelayMs: 0 });
  const id = await runtime.sessionCreate();
  const events: RuntimeEvent[] = [];

  await runtime.runtimeChatSend(id, "Summarize active scope", "./engagement", (event) => {
    events.push(event);
  });

  assert.ok(events.some((event) => event.kind === "delta"));
  assert.equal(events[events.length - 1]?.kind, "finished");

  const history = await runtime.sessionHistory(id);
  assert.ok(history.some((item) => item.kind === "user" && item.text === "Summarize active scope"));
  assert.ok(history.some((item) => item.kind === "assistant"));

  const budget = await runtime.budgetStatus(id);
  assert.equal(budget.stepsUsed, 1);
});

test("runtimeDecide resolves pending approvals and rejects stale approval ids", async () => {
  const runtime = new WebRuntime({ streamDelayMs: 0 });
  const pending = await runtime.pendingApprovals();
  assert.equal(pending.length, 1);

  const target = pending[0];
  const events: RuntimeEvent[] = [];
  await runtime.runtimeDecide(target.sessionId, "approve", (event) => events.push(event), target.id);

  assert.equal(events[events.length - 1]?.kind, "finished");
  assert.equal((await runtime.pendingApprovals()).length, 0);

  await assert.rejects(
    () => runtime.runtimeDecide(target.sessionId, "deny", () => {}, target.id),
    /no longer pending/,
  );
});

test("engagementStart validates URL and creates a scoped engagement session", async () => {
  const runtime = new WebRuntime({ streamDelayMs: 0 });
  await assert.rejects(() => runtime.engagementStart("", "./engagement", () => {}), /required/);

  const events: RuntimeEvent[] = [];
  await runtime.engagementStart("https://target.example.com", "./engagement", (event) => {
    events.push(event);
  });

  const started = events.find((e): e is Extract<RuntimeEvent, { kind: "started" }> => e.kind === "started");
  assert.ok(started);
  const report = await runtime.reportRead(started.sessionId);
  assert.match(report.text, /target\.example\.com/);
});

test("modeSet, modelSet, and settingsSave validate and update configuration", async () => {
  const runtime = new WebRuntime({ streamDelayMs: 0 });
  await assert.rejects(() => runtime.modeSet("invalid"), /ask or full_auto/);
  assert.equal(await runtime.modeSet("full_auto"), "full_auto");
  assert.equal(await runtime.modelSet("gpt-4o"), "gpt-4o");

  await runtime.settingsSave("https://proxy.example.com", "env:CUSTOM_KEY", "o3-mini");
  const snapshot = await runtime.appReady();
  assert.equal(snapshot.settings.mode, "full_auto");
  assert.equal(snapshot.settings.baseUrl, "https://proxy.example.com");
  assert.equal(snapshot.settings.apiKeySource, "env");
  assert.equal(snapshot.settings.apiKeyHint, "env:CUSTOM_KEY");
  assert.equal(snapshot.settings.defaultModel, "o3-mini");
});

test("settingsSaveExtended validates proxy/budgets and syncs live session ceilings", async () => {
  const runtime = new WebRuntime({ streamDelayMs: 0 });
  const initial = await runtime.appReady();
  const primaryId = initial.sessions[0].id;

  await assert.rejects(
    () =>
      runtime.settingsSaveExtended({
        workspace: "./engagement",
        retentionDays: 30,
        baseUrl: "https://api.openai.com",
        apiKey: "env:OPENAI_API_KEY",
        defaultModel: "gpt-4.1",
        timeoutMs: 60000,
        mode: "ask",
        llmPlanning: true,
        budgets: { maxSteps: 60, maxToolCalls: 150, maxNetworkCalls: 90, requestsPerMinute: 45, maxTokens: 250000 },
        scope: { inScope: ["app.example.com"], outOfScope: [], notes: "ROE note" },
        network: { allowProxy: true, proxyUrl: "not-a-url", allowNetworkWrite: false, allowIntrusive: false },
        externalTools: { enabled: true, autoDetect: true, browserAdapter: "playwright" },
      }),
    /Proxy URL/,
  );

  await runtime.settingsSaveExtended({
    workspace: "./engagements-2026",
    retentionDays: 90,
    baseUrl: "https://api.openai.com",
    apiKey: "env:OPENAI_API_KEY",
    defaultModel: "gpt-4.1",
    timeoutMs: 45000,
    mode: "full_auto",
    llmPlanning: true,
    budgets: { maxSteps: 60, maxToolCalls: 150, maxNetworkCalls: 90, requestsPerMinute: 45, maxTokens: 250000 },
    scope: { inScope: ["app.example.com", "api.example.com"], outOfScope: ["admin.example.com"], notes: "Authorized scope" },
    network: { allowProxy: true, proxyUrl: "http://127.0.0.1:8080", allowNetworkWrite: true, allowIntrusive: false },
    externalTools: { enabled: true, autoDetect: false, browserAdapter: "playwright" },
  });

  const updated = await runtime.appReady();
  assert.equal(updated.settings.workspace, "./engagements-2026");
  assert.equal(updated.settings.retentionDays, 90);
  assert.equal(updated.settings.timeoutMs, 45000);
  assert.equal(updated.settings.llmPlanning, true);
  assert.equal(updated.settings.budgets.maxSteps, 60);
  assert.deepEqual(updated.settings.scope?.inScope, ["app.example.com", "api.example.com"]);
  assert.equal(updated.settings.network?.allowProxy, true);
  assert.equal(updated.settings.externalTools?.browserAdapter, "playwright");

  const budget = await runtime.budgetStatus(primaryId);
  assert.equal(budget.stepsMax, 60);
  assert.equal(budget.rpmMax, 45);
});
