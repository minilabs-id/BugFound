/**
 * A bare target URL means "start an engagement" instead of a chat message.
 * Deliberately strict: one token, an http(s) scheme and a host, so prose that
 * merely mentions a URL still goes to the model.
 */
export function looksLikeTargetUrl(text: string): boolean {
  const value = text.trim();
  if (!value || /\s/.test(value)) return false;
  // A dotted host, `localhost`, or a bracketed IPv6 literal. The last two are
  // how a local lab target is addressed, and refusing them silently turned a
  // pasted lab URL into a chat message.
  return /^https?:\/\/(?:localhost|[\w.-]+\.[\w-]+|\[[0-9a-f:]+\])(?::\d+)?(?:[/?#]|$)/i.test(value);
}

/** Compact token count for the live context indicator: 950, 23K, 1M, 1.2M. */
export function formatTokens(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  const n = Math.max(0, Math.round(value));
  if (n < 1000) return String(n);
  if (n < 999_500) return `${Math.round(n / 1000)}K`;
  const millions = n / 1_000_000;
  return `${millions >= 10 ? Math.round(millions) : millions.toFixed(1).replace(/\.0$/, "")}M`;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

const pad2 = (value: number) => String(value).padStart(2, "0");

/**
 * "09:41" for today, "12 Mar 09:41" otherwise. Empty for absent input.
 *
 * Built from parts with English month names instead of the machine locale: the
 * console has one language, and `toLocaleTimeString` on an Indonesian-locale
 * machine renders "06.06", which reads like a date rather than a time.
 */
export function formatTime(value: string | null | undefined): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const time = `${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) return time;
  return `${pad2(date.getDate())} ${MONTHS[date.getMonth()]} ${time}`;
}

/** "3m 12s", "48s", "1h 04m". Used for durations in the activity rows. */
export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "";
  const totalSeconds = Math.round(ms / 1000);
  if (totalSeconds < 60) return `${totalSeconds}s`;
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (minutes < 60) return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${String(minutes % 60).padStart(2, "0")}m`;
}

/** One-line error for the notice bar. Keeps the first line, capped. */
export function summarizeError(text: string, limit = 120): string {
  const first = (text ?? "").split("\n")[0].trim();
  return first.length > limit ? `${first.slice(0, limit)}…` : first;
}

/** Short, stable label for a session id: 8 characters, as the backend emits them. */
export function shortId(id: string): string {
  return id.slice(0, 8);
}
