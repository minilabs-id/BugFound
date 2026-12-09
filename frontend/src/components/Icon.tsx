/**
 * Shared icon component backed by Bootstrap Icons (MIT).
 *
 * Call sites keep the app's own semantic names (`send`, `target`, ...); this
 * map translates each to a `bi-*` class from the locally bundled
 * bootstrap-icons font. The font ships with the app bundle (`frontend/dist`),
 * so nothing is fetched at runtime and the strict CSP stays satisfied.
 *
 * Two names have no Bootstrap equivalent and keep custom SVG glyphs:
 * - `core`: the activity/pulse glyph used as the app's brand-adjacent mark.
 * - `finding`: we reuse `bi-bug` instead — Bootstrap has no marker glyph.
 *   (kept in the map below, not custom)
 */
export type IconName =
  | "plus"
  | "send"
  | "target"
  | "stop"
  | "settings"
  | "sun"
  | "moon"
  | "monitor"
  | "key"
  | "link"
  | "core"
  | "sessions"
  | "finding"
  | "check"
  | "close"
  | "eye"
  | "eyeOff"
  | "clock"
  | "trash"
  | "alert"
  | "copy"
  | "chevronDown"
  | "external"
  | "refresh"
  | "file"
  | "arrowDown";

/** Semantic name → Bootstrap Icons class. */
const BOOTSTRAP: Partial<Record<IconName, string>> = {
  plus: "bi-plus-lg",
  send: "bi-send",
  target: "bi-crosshair",
  stop: "bi-square-fill",
  settings: "bi-gear",
  sun: "bi-sun",
  moon: "bi-moon-stars",
  monitor: "bi-display",
  key: "bi-key",
  link: "bi-link-45deg",
  sessions: "bi-layout-sidebar-inset",
  finding: "bi-bug",
  check: "bi-check-lg",
  close: "bi-x-lg",
  eye: "bi-eye",
  eyeOff: "bi-eye-slash",
  clock: "bi-clock-history",
  trash: "bi-trash",
  alert: "bi-exclamation-triangle",
  copy: "bi-copy",
  chevronDown: "bi-chevron-down",
  external: "bi-box-arrow-up-right",
  refresh: "bi-arrow-clockwise",
  file: "bi-file-earmark-text",
  arrowDown: "bi-arrow-down",
  // `core` intentionally absent: custom SVG below.
};

interface IconProps {
  name: IconName;
  size?: number;
  className?: string;
}

export function Icon({ name, size = 16, className }: IconProps) {
  const glyph = BOOTSTRAP[name];
  if (glyph) {
    return (
      <i
        className={`bi ${glyph}${className ? ` ${className}` : ""}`}
        style={{ fontSize: size, lineHeight: 1 }}
        aria-hidden="true"
      />
    );
  }
  // No Bootstrap equivalent for the pulse/core mark — keep the original
  // stroke glyph so the brand-adjacent icon stays exactly as designed.
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d="M3 12h4l3-7 4 14 3-7h4" />
    </svg>
  );
}
