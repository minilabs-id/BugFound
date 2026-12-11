import { describe, expect, it } from "vitest";
import {
  OPENROUTER_BASE_URL,
  OPENAI_BASE_URL,
  buildModelEndpointCandidates,
  detectProviderPreset,
  fetchProviderModels,
  isOpenRouterApiKey,
  normalizeProviderBaseUrl,
  parseModelsPayload,
  resolveBaseUrlForApiKey,
  sanitizeDiscoveryError,
  shouldAutoFetchModels,
} from "./providerDiscovery";
import { WebRuntime } from "./webRuntime";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("providerDiscovery", () => {
  it("detects OpenRouter API keys and auto-switches default OpenAI URL to OpenRouter", () => {
    const key = "sk-or-v1-1234567890abcdef";
    expect(isOpenRouterApiKey(key)).toBe(true);
    expect(isOpenRouterApiKey("sk-proj-abc123456789")).toBe(false);
    expect(resolveBaseUrlForApiKey(OPENAI_BASE_URL, key)).toBe(OPENROUTER_BASE_URL);
    expect(resolveBaseUrlForApiKey("", key)).toBe(OPENROUTER_BASE_URL);
    // Custom non-OpenAI endpoints stay untouched
    expect(resolveBaseUrlForApiKey("https://proxy.corp.example/v1", key)).toBe(
      "https://proxy.corp.example/v1",
    );
  });

  it("normalizes OpenRouter and shorthand provider base URLs", () => {
    expect(normalizeProviderBaseUrl("https://openrouter.ai")).toBe(OPENROUTER_BASE_URL);
    expect(normalizeProviderBaseUrl("https://openrouter.ai/")).toBe(OPENROUTER_BASE_URL);
    expect(normalizeProviderBaseUrl("https://openrouter.ai/api")).toBe(OPENROUTER_BASE_URL);
    expect(normalizeProviderBaseUrl("https://openrouter.ai/api/v1/models")).toBe(OPENROUTER_BASE_URL);
    expect(normalizeProviderBaseUrl("https://openrouter.ai/api/v1/chat/completions")).toBe(
      OPENROUTER_BASE_URL,
    );
    expect(normalizeProviderBaseUrl("https://api.openai.com/")).toBe("https://api.openai.com");
    expect(detectProviderPreset(OPENROUTER_BASE_URL)).toBe("openrouter");
    expect(detectProviderPreset(OPENAI_BASE_URL)).toBe("openai");
  });

  it("builds accurate model endpoint candidates for OpenRouter and OpenAI-compatible hosts", () => {
    expect(buildModelEndpointCandidates("https://openrouter.ai")).toEqual([
      "https://openrouter.ai/api/v1/models",
    ]);
    expect(buildModelEndpointCandidates("https://openrouter.ai/api/v1")).toEqual([
      "https://openrouter.ai/api/v1/models",
    ]);
    expect(buildModelEndpointCandidates("https://api.openai.com")).toEqual([
      "https://api.openai.com/v1/models",
      "https://api.openai.com/models",
      "https://api.openai.com/api/v1/models",
    ]);
  });

  it("parses, deduplicates, and sorts model payloads", () => {
    const models = parseModelsPayload({
      data: [
        { id: "openai/gpt-4o" },
        { id: "anthropic/claude-3.7-sonnet" },
        { id: "openai/gpt-4o" },
        { id: "  google/gemini-2.5-pro  " },
        { id: "" },
      ],
    });
    expect(models).toEqual([
      "anthropic/claude-3.7-sonnet",
      "google/gemini-2.5-pro",
      "openai/gpt-4o",
    ]);
  });

  it("redacts raw API keys from sanitized error text", () => {
    const secret = "sk-or-v1-supersecret999";
    const cleaned = sanitizeDiscoveryError(`Failed with key ${secret}`, secret);
    expect(cleaned).not.toContain(secret);
    expect(cleaned).toContain("[redacted]");
  });

  it("auto-fetches for OpenRouter and local hosts, or remote hosts with literal keys", () => {
    expect(shouldAutoFetchModels(OPENROUTER_BASE_URL, "")).toBe(true);
    expect(shouldAutoFetchModels("http://127.0.0.1:11434/v1", "")).toBe(true);
    expect(shouldAutoFetchModels(OPENAI_BASE_URL, "env:OPENAI_API_KEY")).toBe(false);
    expect(shouldAutoFetchModels(OPENAI_BASE_URL, "sk-proj-1234567890abcd")).toBe(true);
  });

  it("fetches models from OpenRouter with Bearer authorization header", async () => {
    const calls: { url: string; auth: string | null }[] = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({ url: String(input), auth: headers.get("Authorization") });
      return jsonResponse({
        data: [
          { id: "anthropic/claude-3.7-sonnet" },
          { id: "deepseek/deepseek-r1" },
        ],
      });
    };

    const models = await fetchProviderModels({
      baseUrl: "https://openrouter.ai",
      apiKey: "sk-or-v1-testkey123456",
      fetchImpl: mockFetch,
    });

    expect(calls).toEqual([
      {
        url: "https://openrouter.ai/api/v1/models",
        auth: "Bearer sk-or-v1-testkey123456",
      },
    ]);
    expect(models).toEqual([
      "anthropic/claude-3.7-sonnet",
      "deepseek/deepseek-r1",
    ]);
  });

  it("surfaces auth errors clearly without leaking the key", async () => {
    const mockFetch: typeof fetch = async () => jsonResponse({ error: "invalid key" }, 401);
    await expect(
      fetchProviderModels({
        baseUrl: OPENROUTER_BASE_URL,
        apiKey: "sk-or-v1-badkey999999",
        fetchImpl: mockFetch,
      }),
    ).rejects.toThrow("Authentication failed (401)");
  });

  it("loads OpenRouter models in WebRuntime using draft credentials and persists normalized URL without storing raw key", async () => {
    const seenUrls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      seenUrls.push(String(input));
      return jsonResponse({
        data: [
          { id: "openai/gpt-4.1" },
          { id: "anthropic/claude-3.7-sonnet" },
        ],
      });
    };

    const runtime = new WebRuntime({ persist: false, fetchImpl: mockFetch });

    // Default demo state returns built-in models without hitting the network.
    const initial = await runtime.modelsList();
    expect(initial).toContain("gpt-4.1");
    expect(seenUrls).toHaveLength(0);

    // Passing an OpenRouter key with default OpenAI URL auto-resolves to OpenRouter and fetches live models.
    const draftModels = await runtime.modelsList({
      baseUrl: OPENAI_BASE_URL,
      apiKey: "sk-or-v1-draftkey123456",
    });
    expect(seenUrls).toEqual(["https://openrouter.ai/api/v1/models"]);
    expect(draftModels).toEqual(["anthropic/claude-3.7-sonnet", "openai/gpt-4.1"]);

    // Saving stores normalized baseUrl and keeps literal key in memory only (not echoed in snapshot).
    await runtime.settingsSave("https://openrouter.ai", "sk-or-v1-savedkey123456", "anthropic/claude-3.7-sonnet");
    const snap = await runtime.appReady();
    expect(snap.settings.baseUrl).toBe(OPENROUTER_BASE_URL);
    expect(snap.settings.apiKeySource).toBe("literal");
    expect(snap.settings.apiKeyHint).toBe("");
    expect(snap.settings.defaultModel).toBe("anthropic/claude-3.7-sonnet");
  });
});
