import { describe, expect, it } from "vitest";
import {
  buildChatCompletionsUrl,
  extractProviderError,
  streamProviderChat,
} from "./providerChat";
import { OPENROUTER_BASE_URL } from "./providerDiscovery";
import type { RuntimeEvent } from "./types";
import { WebRuntime } from "./webRuntime";

function sseResponse(frames: string[]): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const frame of frames) {
        controller.enqueue(encoder.encode(frame));
      }
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { "Content-Type": "text/event-stream" },
  });
}

describe("providerChat", () => {
  it("builds normalized chat completion endpoints for OpenRouter and OpenAI-compatible hosts", () => {
    expect(buildChatCompletionsUrl("https://openrouter.ai")).toBe(
      "https://openrouter.ai/api/v1/chat/completions",
    );
    expect(buildChatCompletionsUrl("https://openrouter.ai/api/v1")).toBe(
      "https://openrouter.ai/api/v1/chat/completions",
    );
    expect(buildChatCompletionsUrl("https://api.openai.com")).toBe(
      "https://api.openai.com/v1/chat/completions",
    );
    expect(buildChatCompletionsUrl("http://127.0.0.1:11434/v1")).toBe(
      "http://127.0.0.1:11434/v1/chat/completions",
    );
  });

  it("extracts actionable OpenRouter errors and redacts the API key", () => {
    const key = "sk-or-v1-secret987654";
    const privacy = extractProviderError(
      404,
      JSON.stringify({
        error: {
          message: "No endpoints found matching your data policy (Free model publication).",
        },
      }),
      OPENROUTER_BASE_URL,
      key,
    );
    expect(privacy).toContain("openrouter.ai/settings/privacy");

    const auth = extractProviderError(
      401,
      JSON.stringify({ error: { message: `Invalid token ${key}` } }),
      OPENROUTER_BASE_URL,
      key,
    );
    expect(auth).toContain("Authentication failed (401)");
    expect(auth).not.toContain(key);
    expect(auth).toContain("[redacted]");
  });

  it("streams OpenRouter SSE deltas and usage cleanly", async () => {
    const deltas: string[] = [];
    const seen: { url: string; auth: string | null; title: string | null; model: string }[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      const parsedBody = JSON.parse(String(init?.body ?? "{}")) as { model: string };
      seen.push({
        url: String(input),
        auth: headers.get("Authorization"),
        title: headers.get("X-Title"),
        model: parsedBody.model,
      });
      return sseResponse([
        'data: {"model":"google/gemma-4-31b-it:free","choices":[{"delta":{"content":"Halo "}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"dari OpenRouter!"}}],"usage":{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20}}\n\n',
        "data: [DONE]\n\n",
      ]);
    };

    const result = await streamProviderChat({
      baseUrl: "https://openrouter.ai",
      apiKey: "sk-or-v1-test12345678",
      model: "google/gemma-4-31b-it:free",
      messages: [{ role: "user", content: "Halo" }],
      fetchImpl: mockFetch,
      onDelta: (chunk) => deltas.push(chunk),
    });

    expect(seen).toEqual([
      {
        url: "https://openrouter.ai/api/v1/chat/completions",
        auth: "Bearer sk-or-v1-test12345678",
        title: "BugFound",
        model: "google/gemma-4-31b-it:free",
      },
    ]);
    expect(deltas).toEqual(["Halo ", "dari OpenRouter!"]);
    expect(result.text).toBe("Halo dari OpenRouter!");
    expect(result.usage?.totalTokens).toBe(20);
  });

  it("falls back to non-streaming when upstream rejects stream=true with 400", async () => {
    let attempts = 0;
    const mockFetch: typeof fetch = async (_input, init) => {
      attempts += 1;
      const body = JSON.parse(String(init?.body ?? "{}")) as { stream: boolean };
      if (body.stream) {
        return new Response(
          JSON.stringify({ error: { message: "Streaming is not supported for this model" } }),
          { status: 400, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          model: "openrouter/free",
          choices: [{ message: { content: "Fallback JSON reply works" } }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const result = await streamProviderChat({
      baseUrl: OPENROUTER_BASE_URL,
      apiKey: "sk-or-v1-test12345678",
      model: "openrouter/free",
      messages: [{ role: "user", content: "test" }],
      fetchImpl: mockFetch,
    });

    expect(attempts).toBe(2);
    expect(result.text).toBe("Fallback JSON reply works");
  });

  it("runs real OpenRouter chat through WebRuntime and updates session model & messages", async () => {
    const mockFetch: typeof fetch = async () =>
      sseResponse([
        'data: {"model":"openrouter/free","choices":[{"delta":{"content":"Siap, "}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"chat OpenRouter berhasil!"}}]}\n\n',
        "data: [DONE]\n\n",
      ]);

    const runtime = new WebRuntime({ persist: false, fetchImpl: mockFetch, streamDelayMs: 0 });
    await runtime.settingsSave(OPENROUTER_BASE_URL, "sk-or-v1-livekey123456", "openrouter/free");

    const sessionId = await runtime.sessionCreate();
    const events: RuntimeEvent[] = [];
    await runtime.runtimeChatSend(sessionId, "Halo test openrouter", ".", (e) => events.push(e));

    const deltas = events
      .filter((e): e is Extract<RuntimeEvent, { kind: "delta" }> => e.kind === "delta")
      .map((e) => e.text)
      .join("");
    expect(deltas).toBe("Siap, chat OpenRouter berhasil!");

    const finished = events.find((e) => e.kind === "finished");
    expect(finished).toBeDefined();

    const history = await runtime.sessionHistory(sessionId);
    expect(history.map((m) => m.role)).toEqual(["user", "assistant"]);
    expect(history[1]?.text).toBe("Siap, chat OpenRouter berhasil!");

    const status = await runtime.runtimeStatus();
    expect(status.busy).toBe(false);
  });

  it("surfaces OpenRouter errors cleanly in WebRuntime without leaving session stuck busy", async () => {
    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({ error: { message: "Rate limit exceeded: free-models-per-min" } }),
        { status: 429, headers: { "Content-Type": "application/json" } },
      );

    const runtime = new WebRuntime({ persist: false, fetchImpl: mockFetch, streamDelayMs: 0 });
    await runtime.settingsSave(OPENROUTER_BASE_URL, "sk-or-v1-livekey123456", "openrouter/free");

    const sessionId = await runtime.sessionCreate();
    const events: RuntimeEvent[] = [];
    await runtime.runtimeChatSend(sessionId, "Halo", ".", (e) => events.push(e));

    const err = events.find((e): e is Extract<RuntimeEvent, { kind: "error" }> => e.kind === "error");
    expect(err?.text).toContain("429");
    expect((await runtime.runtimeStatus()).busy).toBe(false);
  });

  it("preserves past session models on settingsSave and bumps replied sessions to the top of history", async () => {
    const mockFetch: typeof fetch = async () =>
      sseResponse([
        'data: {"model":"openrouter/free","choices":[{"delta":{"content":"Ok"}}]}\n\n',
        "data: [DONE]\n\n",
      ]);

    const runtime = new WebRuntime({ persist: false, fetchImpl: mockFetch, streamDelayMs: 0 });
    const before = await runtime.sessionsList();
    expect(before[0]?.model).toBe("gpt-4.1");
    expect(before[1]?.model).toBe("gpt-4.1");

    await runtime.settingsSave(OPENROUTER_BASE_URL, "sk-or-v1-livekey123456", "openrouter/free");
    const afterSave = await runtime.sessionsList();
    // Historical sessions keep the model they actually ran with.
    expect(afterSave[0]?.model).toBe("gpt-4.1");
    expect(afterSave[1]?.model).toBe("gpt-4.1");

    // Sending a message to the older second session bumps it to the top and records the model used.
    const olderId = afterSave[1]!.id;
    await runtime.runtimeChatSend(olderId, "Re-check headers", ".", () => {});
    const afterReply = await runtime.sessionsList();
    expect(afterReply[0]?.id).toBe(olderId);
    expect(afterReply[0]?.model).toBe("openrouter/free");
    expect(afterReply[1]?.model).toBe("gpt-4.1");
  });
});
