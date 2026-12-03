export function formatCount(value: number): string {
  // Deterministic grouping regardless of the runtime locale. en-US gives
  // "1,234,567"; a locale-dependent format would make counters ambiguous.
  return new Intl.NumberFormat("en-US").format(value);
}

export function formatBudget(value: number): string {
  if (value === 0) return "unlimited";
  return formatCount(value);
}
