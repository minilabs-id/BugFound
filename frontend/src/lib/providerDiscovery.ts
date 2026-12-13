export type ProviderPresetId = "openai" | "openrouter" | "ollama" | "custom";

export interface ProviderPreset {
  id: Exclude<ProviderPresetId, "custom">;
  label: string;
  baseUrl: string;
  keyPlaceholder: string;
}

export const OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1";
export const OPENAI_BASE_URL = "https://api.openai.com";
export const OLLAMA_BASE_URL = "http://127.0.0.1:11434/v1";

export const PROVIDER_PRESETS: ProviderPreset[] = [
  {
    id: "openai",
    label: "OpenAI",
    baseUrl: OPENAI_BASE_URL,
    keyPlaceholder: "sk-... or env:OPENAI_API_KEY",
  },
  {
    id: "openrouter",
    label: "OpenRouter",
    baseUrl: OPENROUTER_BASE_URL,
    keyPlaceholder: "sk-or-v1-... or env:OPENROUTER_API_KEY",
  },
  {
    id: "ollama",
    label: "Ollama / Local",
    baseUrl: OLLAMA_BASE_URL,
    keyPlaceholder: "Optional for local servers",
  },
];

export interface ModelsListOptions {
  baseUrl?: string;
  apiKey?: string;
}

export function isOpenRouterApiKey(apiKey: string): boolean {
  const trimmed = apiKey.trim();
  return /^sk-or-(?:v1-)?[a-zA-Z0-9_-]{8,}$/.test(trimmed) || trimmed.startsWith("sk-or-");
}

export function isOpenRouterHost(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl.trim()).hostname.toLowerCase();
    return host === "openrouter.ai" || host.endsWith(".openrouter.ai");
  } catch {
    return false;
  }
}

export function isLocalHostUrl(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl.trim()).hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  } catch {
    return false;
  }
}

export function detectProviderPreset(baseUrl: string): ProviderPresetId {
  const trimmed = baseUrl.trim().toLowerCase();
  if (!trimmed) return "custom";
  if (isOpenRouterHost(trimmed)) return "openrouter";
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    if (host === "api.openai.com") return "openai";
    if (isLocalHostUrl(trimmed) && (parsed.port === "11434" || parsed.pathname.includes("/v1"))) {
      return "ollama";
    }
  } catch {
    return "custom";
  }
  return "custom";
}

/**
 * Normalize provider base URLs so common shorthand inputs work cleanly:
 * - https://openrouter.ai -> https://openrouter.ai/api/v1
 * - https://openrouter.ai/api -> https://openrouter.ai/api/v1
 * - https://openrouter.ai/api/v1/models -> https://openrouter.ai/api/v1
 * - https://openrouter.ai/api/v1/chat/completions -> https://openrouter.ai/api/v1
 */
export function normalizeProviderBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, "");
  if (!trimmed) return "";

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return trimmed;
  }

  let pathname = parsed.pathname.replace(/\/+$/, "");
  if (pathname.endsWith("/chat/completions")) {
    pathname = pathname.slice(0, -"/chat/completions".length);
  } else if (pathname.endsWith("/models")) {
    pathname = pathname.slice(0, -"/models".length);
  }

  const host = parsed.hostname.toLowerCase();
  if (host === "openrouter.ai" || host.endsWith(".openrouter.ai")) {
    if (pathname === "" || pathname === "/v1") {
      pathname = "/api/v1";
    } else if (pathname === "/api") {
      pathname = "/api/v1";
    }
  }

  return `${parsed.origin}${pathname}`;
}

export function isValidHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.trim());
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

/**
 * If the user pastes an OpenRouter key while the Base URL is blank or still on
 * the default OpenAI endpoint, auto-switch to OpenRouter's API base URL.
 */
export function resolveBaseUrlForApiKey(currentBaseUrl: string, apiKey: string): string {
  if (!isOpenRouterApiKey(apiKey)) {
    return currentBaseUrl;
  }
  const normalizedCurrent = normalizeProviderBaseUrl(currentBaseUrl).toLowerCase();
  if (
    !normalizedCurrent ||
    normalizedCurrent === OPENAI_BASE_URL ||
    normalizedCurrent === `${OPENAI_BASE_URL}/v1`
  ) {
    return OPENROUTER_BASE_URL;
  }
  return currentBaseUrl;
}

export function buildModelEndpointCandidates(rawBaseUrl: string): string[] {
  const normalized = normalizeProviderBaseUrl(rawBaseUrl);
  if (!normalized || !isValidHttpUrl(normalized)) {
    return [];
  }

  const candidates: string[] = [];
  const pushUnique = (url: string) => {
    if (!candidates.includes(url)) {
      candidates.push(url);
    }
  };

  if (normalized.endsWith("/api/v1")) {
    pushUnique(`${normalized}/models`);
  } else if (normalized.endsWith("/v1")) {
    pushUnique(`${normalized}/models`);
    pushUnique(`${normalized.slice(0, -"/v1".length)}/models`);
  } else {
    pushUnique(`${normalized}/v1/models`);
    pushUnique(`${normalized}/models`);
    pushUnique(`${normalized}/api/v1/models`);
  }

  return candidates;
}

export function parseModelsPayload(payload: unknown): string[] {
  const seen = new Set<string>();
  const models: string[] = [];

  const add = (value: unknown) => {
    if (typeof value !== "string") return;
    const id = value.trim();
    if (!id || seen.has(id)) return;
    seen.add(id);
    models.push(id);
  };

  const readEntries = (entries: unknown[]) => {
    for (const item of entries) {
      if (typeof item === "string") {
        add(item);
      } else if (item && typeof item === "object") {
        const record = item as Record<string, unknown>;
        add(record.id ?? record.model ?? record.name);
      }
    }
  };

  if (Array.isArray(payload)) {
    readEntries(payload);
  } else if (payload && typeof payload === "object") {
    const record = payload as Record<string, unknown>;
    if (Array.isArray(record.data)) {
      readEntries(record.data);
    } else if (Array.isArray(record.models)) {
      readEntries(record.models);
    }
  }

  return models.sort((a, b) => a.localeCompare(b));
}

export function sanitizeDiscoveryError(message: string, apiKey?: string): string {
  let clean = message.trim();
  const trimmedKey = apiKey?.trim();
  if (trimmedKey && trimmedKey.length >= 6) {
    clean = clean.split(trimmedKey).join("[redacted]");
  }
  return clean || "Could not load models from provider.";
}

export function shouldAutoFetchModels(baseUrl: string, apiKey: string): boolean {
  const normalized = normalizeProviderBaseUrl(baseUrl);
  if (!isValidHttpUrl(normalized)) return false;

  const trimmedKey = apiKey.trim();
  // OpenRouter's /api/v1/models endpoint works with or without an API key,
  // and local endpoints (Ollama/LM Studio/vLLM) often require no key.
  if (isOpenRouterHost(normalized) || isLocalHostUrl(normalized)) {
    return true;
  }
  // An empty field means "use the key already stored for this provider": the
  // Rust backend resolves it, so discovery must still run.
  if (!trimmedKey) {
    return true;
  }
  // An `env:VAR` reference is resolved server-side too — never gate on its length.
  if (trimmedKey.startsWith("env:")) {
    return true;
  }
  return trimmedKey.length >= 12;
}

export async function fetchProviderModels(
  options: {
    baseUrl: string;
    apiKey?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
    signal?: AbortSignal;
  },
): Promise<string[]> {
  const candidates = buildModelEndpointCandidates(options.baseUrl);
  if (candidates.length === 0) {
    throw new Error("Base URL must be a valid http(s) URL.");
  }

  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new Error("Fetch API is unavailable in this environment.");
  }

  const trimmedKey = options.apiKey?.trim() ?? "";
  const hasLiteralKey = trimmedKey.length > 0 && !trimmedKey.startsWith("env:");
  const timeoutMs = Math.max(2000, Math.min(options.timeoutMs ?? 15000, 30000));
  let lastError = "Could not load models from provider.";

  for (const url of candidates) {
    const controller = new AbortController();
    const onExternalAbort = () => controller.abort();
    if (options.signal) {
      if (options.signal.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      options.signal.addEventListener("abort", onExternalAbort, { once: true });
    }
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const headers: Record<string, string> = {
        Accept: "application/json",
      };
      if (hasLiteralKey) {
        headers.Authorization = `Bearer ${trimmedKey}`;
      }

      const response = await fetchFn(url, {
        method: "GET",
        headers,
        signal: controller.signal,
      });

      if (!response.ok) {
        if (response.status === 401 || response.status === 403) {
          lastError = `Authentication failed (${response.status}). Check your API key.`;
          // Do not retry alternate paths on auth rejection.
          break;
        }
        lastError = `Provider returned HTTP ${response.status} at ${url}.`;
        continue;
      }

      let payload: unknown;
      try {
        payload = await response.json();
      } catch {
        lastError = `Invalid JSON response from ${url}.`;
        continue;
      }

      const models = parseModelsPayload(payload);
      if (models.length > 0) {
        return models;
      }
      lastError = `Provider returned an empty model list at ${url}.`;
    } catch (error) {
      if (options.signal?.aborted) {
        throw error;
      }
      if (error instanceof Error && error.name === "AbortError") {
        lastError = `Request to ${url} timed out after ${Math.round(timeoutMs / 1000)}s.`;
      } else {
        const raw = error instanceof Error ? error.message : String(error);
        lastError = sanitizeDiscoveryError(
          `Network error reaching ${url}: ${raw}`,
          trimmedKey,
        );
      }
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onExternalAbort);
    }
  }

  throw new Error(sanitizeDiscoveryError(lastError, trimmedKey));
}
