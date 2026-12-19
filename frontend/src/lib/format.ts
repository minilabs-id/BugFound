export function formatCount(value: number): string {
  // Deterministic grouping regardless of the runtime locale. en-US gives
  // "1,234,567"; a locale-dependent format would make counters ambiguous.
  return new Intl.NumberFormat("en-US").format(value);
}

export function formatBudget(value: number): string {
  if (value === 0) return "unlimited";
  return formatCount(value);
}

/**
 * Parse an operator-entered numeric budget. Empty/negative/NaN and values
 * beyond the safe-integer range become 0 ("unlimited"); oversized values are
 * clamped instead of being sent as a float that serde rejects.
 */
export function parseBudgetInput(raw: string, max = Number.MAX_SAFE_INTEGER): number {
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > Number.MAX_SAFE_INTEGER) {
    return 0;
  }
  return Math.min(Math.floor(parsed), max);
}

const TARGET_URL_RE = /\bhttps?:\/\/[^\s"'<>]+/i;

/** Returns the first valid http(s) target URL embedded in composer text, or null. */
export function extractTargetUrl(input: string): string | null {
  const match = input.trim().match(TARGET_URL_RE);
  if (!match) return null;
  const candidate = match[0].replace(/[),.;!?]+$/, "");
  try {
    const parsed = new URL(candidate);
    if ((parsed.protocol === "http:" || parsed.protocol === "https:") && parsed.hostname) {
      return parsed.toString();
    }
  } catch {
    return null;
  }
  return null;
}

export function formatCompactCount(value: number): string {
  if (value >= 1_000_000) {
    const m = value / 1_000_000;
    return `${m % 1 === 0 ? m.toFixed(0) : m.toFixed(1)}M`;
  }
  if (value >= 1_000) {
    const k = value / 1_000;
    return `${k >= 100 || k % 1 === 0 ? k.toFixed(0) : k.toFixed(1)}k`;
  }
  return String(value);
}

export type BudgetTone = "normal" | "warn" | "danger";

/** Formats a running-turn duration the way Minicode does: MM:SS, or H:MM:SS past an hour. */
export function formatElapsed(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  if (hours > 0) {
    return `${hours}:${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
  }
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

/** Returns subtle warning/danger tone when session usage nears its configured ceiling. */
export function budgetTone(used: number, max: number): BudgetTone {
  if (max <= 0) return "normal";
  const ratio = used / max;
  if (ratio >= 0.95) return "danger";
  if (ratio >= 0.8) return "warn";
  return "normal";
}


