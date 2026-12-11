import {
  isOpenRouterHost,
  normalizeProviderBaseUrl,
  sanitizeDiscoveryError,
} from "./providerDiscovery";

export interface ProviderChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface ProviderChatUsage {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
}

export interface ProviderChatResult {
  text: string;
  model: string;
  usage: ProviderChatUsage | null;
}

export function buildChatCompletionsUrl(rawBaseUrl: string): string {
  const normalized = normalizeProviderBaseUrl(rawBaseUrl);
  if (!normalized) {
    throw new Error("Base URL is not configured.");
  }
  if (normalized.endsWith("/api/v1") || normalized.endsWith("/v1")) {
    return `${normalized}/chat/completions`;
  }
  return `${normalized}/v1/chat/completions`;
}

export function extractProviderError(
  status: number,
  bodyText: string,
  baseUrl: string,
  apiKey?: string,
): string {
  let detail = "";
  try {
    const parsed = JSON.parse(bodyText) as {
      error?: {
        message?: string;
        code?: number | string;
        metadata?: { raw?: string; provider_name?: string };
      };
      message?: string;
    };
    const msg = parsed.error?.message ?? parsed.message ?? "";
    const raw = parsed.error?.metadata?.raw ?? "";
    if (msg && raw && !msg.includes(raw)) {
      detail = `${msg} (${raw})`;
    } else {
      detail = msg || raw;
    }
  } catch {
    detail = bodyText.trim().slice(0, 240);
  }

  const isOpenRouter = isOpenRouterHost(baseUrl);
  const lower = detail.toLowerCase();

  if (status === 401) {
    return sanitizeDiscoveryError(
      detail
        ? `Authentication failed (401): ${detail}. Check your API key in Settings.`
        : "Authentication failed (401). Check your API key in Settings.",
      apiKey,
    );
  }

  if (isOpenRouter && status === 404 && lower.includes("data policy")) {
    return sanitizeDiscoveryError(
      `OpenRouter blocked this :free model because of your privacy setting (${detail}). Enable "Free model publication" at openrouter.ai/settings/privacy or choose another model.`,
      apiKey,
    );
  }

  if (isOpenRouter && status === 429) {
    return sanitizeDiscoveryError(
      `OpenRouter rate-limited this model (429): ${detail || "upstream busy"}. Try again shortly or pick another :free model (e.g. openrouter/free).`,
      apiKey,
    );
  }

  if (status === 402) {
    return sanitizeDiscoveryError(
      `Insufficient credits (402): ${detail || "choose a :free model or top up credits"}.`,
      apiKey,
    );
  }

  return sanitizeDiscoveryError(
    detail
      ? `Provider error (${status}): ${detail}`
      : `Provider returned HTTP ${status}.`,
    apiKey,
  );
}

function readContentField(value: unknown): string {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    return value
      .map((part) => {
        if (typeof part === "string") return part;
        if (part && typeof part === "object") {
          const obj = part as Record<string, unknown>;
          if (typeof obj.text === "string") return obj.text;
        }
        return "";
      })
      .join("");
  }
  return "";
}

function parseUsage(raw: unknown): ProviderChatUsage | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const promptTokens = typeof obj.prompt_tokens === "number" ? obj.prompt_tokens : 0;
  const completionTokens = typeof obj.completion_tokens === "number" ? obj.completion_tokens : 0;
  const totalTokens =
    typeof obj.total_tokens === "number"
      ? obj.total_tokens
      : promptTokens + completionTokens;
  if (promptTokens === 0 && completionTokens === 0 && totalTokens === 0) {
    return null;
  }
  return { promptTokens, completionTokens, totalTokens };
}

function parseNonStreamingPayload(
  payload: unknown,
  fallbackModel: string,
  baseUrl: string,
  apiKey?: string,
): ProviderChatResult {
  if (!payload || typeof payload !== "object") {
    throw new Error("Provider returned an invalid JSON response.");
  }
  const record = payload as Record<string, unknown>;
  if (record.error && typeof record.error === "object") {
    throw new Error(extractProviderError(502, JSON.stringify(record), baseUrl, apiKey));
  }
  const choices = Array.isArray(record.choices) ? record.choices : [];
  const first = choices[0] as Record<string, unknown> | undefined;
  const message = (first?.message as Record<string, unknown> | undefined) ?? first;
  const content = readContentField(message?.content);
  const reasoning = readContentField(message?.reasoning ?? message?.reasoning_content);
  const text = content || reasoning;
  const model = typeof record.model === "string" && record.model.trim() ? record.model : fallbackModel;
  const usage = parseUsage(record.usage);

  if (!text.trim()) {
    throw new Error("Provider returned an empty response. Try another model.");
  }
  return { text, model, usage };
}

async function consumeSseStream(
  response: Response,
  fallbackModel: string,
  baseUrl: string,
  apiKey: string | undefined,
  onDelta?: (chunk: string) => void,
): Promise<ProviderChatResult> {
  if (!response.body) {
    const raw = await response.text();
    return parseNonStreamingPayload(JSON.parse(raw), fallbackModel, baseUrl, apiKey);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let content = "";
  let reasoning = "";
  let model = fallbackModel;
  let usage: ProviderChatUsage | null = null;

  const processLine = (rawLine: string) => {
    const line = rawLine.trim();
    if (!line || line.startsWith(":")) return;
    if (!line.startsWith("data:")) return;
    const data = line.slice(5).trim();
    if (!data || data === "[DONE]") return;

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(data) as Record<string, unknown>;
    } catch {
      return;
    }

    if (parsed.error && typeof parsed.error === "object") {
      throw new Error(extractProviderError(502, JSON.stringify(parsed), baseUrl, apiKey));
    }

    if (typeof parsed.model === "string" && parsed.model.trim()) {
      model = parsed.model;
    }
    const parsedUsage = parseUsage(parsed.usage);
    if (parsedUsage) {
      usage = parsedUsage;
    }

    const choices = Array.isArray(parsed.choices) ? parsed.choices : [];
    const first = choices[0] as Record<string, unknown> | undefined;
    const delta = (first?.delta as Record<string, unknown> | undefined) ?? (first?.message as Record<string, unknown> | undefined);
    if (!delta) return;

    const piece = readContentField(delta.content);
    if (piece) {
      content += piece;
      onDelta?.(piece);
    }

    const reasoningPiece = readContentField(delta.reasoning ?? delta.reasoning_content);
    if (reasoningPiece) {
      reasoning += reasoningPiece;
    }
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        processLine(line);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      for (const line of buffer.split(/\r?\n/)) {
        processLine(line);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const finalText = content || reasoning;
  if (!finalText.trim()) {
    throw new Error("Model returned an empty response. Try sending again or choose another model.");
  }
  if (!content && reasoning && onDelta) {
    onDelta(reasoning);
  }
  return { text: finalText, model, usage };
}

export async function streamProviderChat(options: {
  baseUrl: string;
  apiKey?: string;
  model: string;
  messages: ProviderChatMessage[];
  timeoutMs?: number;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  onDelta?: (chunk: string) => void;
}): Promise<ProviderChatResult> {
  const url = buildChatCompletionsUrl(options.baseUrl);
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new Error("Fetch API is unavailable in this environment.");
  }

  const trimmedKey = options.apiKey?.trim() ?? "";
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "text/event-stream, application/json",
  };
  if (trimmedKey && !trimmedKey.startsWith("env:")) {
    headers.Authorization = `Bearer ${trimmedKey}`;
  }
  if (isOpenRouterHost(options.baseUrl)) {
    headers["X-Title"] = "BugFound";
    if (
      typeof window !== "undefined" &&
      window.location?.origin &&
      /^https?:\/\//.test(window.location.origin)
    ) {
      headers["HTTP-Referer"] = window.location.origin;
    }
  }

  const runRequest = async (stream: boolean): Promise<ProviderChatResult> => {
    const controller = new AbortController();
    const onExternalAbort = () => controller.abort();
    if (options.signal) {
      if (options.signal.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      options.signal.addEventListener("abort", onExternalAbort, { once: true });
    }
    const timeoutMs = Math.max(5000, Math.min(options.timeoutMs ?? 60000, 120000));
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetchFn(url, {
        method: "POST",
        headers,
        body: JSON.stringify({
          model: options.model,
          messages: options.messages,
          stream,
        }),
        signal: controller.signal,
      });

      if (!response.ok) {
        const errorBody = await response.text().catch(() => "");
        if (stream && response.status === 400 && /stream/i.test(errorBody)) {
          return runRequest(false);
        }
        throw new Error(extractProviderError(response.status, errorBody, options.baseUrl, trimmedKey));
      }

      const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
      if (!stream || contentType.includes("application/json")) {
        const payload = await response.json();
        const result = parseNonStreamingPayload(payload, options.model, options.baseUrl, trimmedKey);
        if (result.text) {
          options.onDelta?.(result.text);
        }
        return result;
      }

      return await consumeSseStream(response, options.model, options.baseUrl, trimmedKey, options.onDelta);
    } catch (error) {
      if (options.signal?.aborted) {
        throw error;
      }
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s. Try again or pick a faster model.`);
      }
      if (error instanceof Error) {
        throw new Error(sanitizeDiscoveryError(error.message, trimmedKey));
      }
      throw new Error(sanitizeDiscoveryError(String(error), trimmedKey));
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onExternalAbort);
    }
  };

  return runRequest(true);
}
