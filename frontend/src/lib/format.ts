export function formatCount(value: number): string {
  return new Intl.NumberFormat("en-US").format(value);
}

export function formatBudget(value: number): string {
  if (value === 0) return "unlimited";
  return formatCount(value);
}

/**
 * A bare target URL means "start an engagement" instead of a chat message.
 * Deliberately strict: one token, an http(s) scheme and a host, so prose that
 * merely mentions a URL still goes to the model.
 */
export function looksLikeTargetUrl(text: string): boolean {
  const value = text.trim();
  if (!value || /\s/.test(value)) return false;
  return /^https?:\/\/[^/\s]+\.[^/\s]+/i.test(value);
}
