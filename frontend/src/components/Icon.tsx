/**
 * Shared icon component backed exclusively by Bootstrap Icons (MIT).
 *
 * Call sites keep the app's own semantic names (`send`, `target`, ...); this
 * map translates each to a `bi-*` class from the locally bundled
 * bootstrap-icons font. The font ships with the app bundle (`frontend/dist`),
 * so nothing is fetched at runtime and the strict CSP stays satisfied.
 * There are no custom/inline SVG icons anywhere in the app.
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

/** Semantic name → Bootstrap Icons class. Total: every name must map. */
const BOOTSTRAP: Record<IconName, string> = {
  plus: "bi-plus-lg",
  send: "bi-send-fill",
  target: "bi-crosshair",
  stop: "bi-square-fill",
  settings: "bi-gear",
  sun: "bi-sun",
  moon: "bi-moon-stars",
  monitor: "bi-display",
  key: "bi-key",
  link: "bi-link-45deg",
  core: "bi-activity",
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
};

interface IconProps {
  name: IconName;
  size?: number;
  className?: string;
}

export function Icon({ name, size = 16, className }: IconProps) {
  return (
    <i
      className={`bi ${BOOTSTRAP[name]}${className ? ` ${className}` : ""}`}
      style={{ fontSize: size, lineHeight: 1 }}
      aria-hidden="true"
    />
  );
}
