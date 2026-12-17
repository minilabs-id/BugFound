export type IconName =
  | "brand"
  | "plus"
  | "send"
  | "target"
  | "steer"
  | "stop"
  | "settings"
  | "sun"
  | "moon"
  | "monitor"
  | "key"
  | "link"
  | "model"
  | "core"
  | "sessions"
  | "gauge"
  | "finding"
  | "check"
  | "close"
  | "eye"
  | "eyeOff"
  | "clock"
  | "trash"
  | "edit"
  | "shield"
  | "alert"
  | "search"
  | "copy"
  | "copied"
  | "chevronRight"
  | "panelRight"
  | "fileText"
  | "keyboard"
  | "refresh"
  | "sliders"
  | "globe"
  | "terminal"
  | "history"
  | "chevronDown"
  | "chevronUp"
  | "arrowUpRight"
  | "arrowDown"
  | "reuse"
  | "download"
  | "lock"
  | "unlock"
  | "pause"
  | "play"
  | "layers"
  | "diff";

const BI_CLASSES: Record<IconName, string> = {
  brand: "bi-shield-check",
  plus: "bi-plus-lg",
  send: "bi-send",
  target: "bi-bullseye",
  steer: "bi-compass",
  stop: "bi-stop-fill",
  settings: "bi-gear",
  sun: "bi-sun",
  moon: "bi-moon",
  monitor: "bi-display",
  key: "bi-key",
  link: "bi-link-45deg",
  model: "bi-cpu",
  core: "bi-activity",
  sessions: "bi-layout-sidebar",
  panelRight: "bi-layout-sidebar-reverse",
  gauge: "bi-speedometer2",
  finding: "bi-bug",
  check: "bi-check-lg",
  close: "bi-x-lg",
  eye: "bi-eye",
  eyeOff: "bi-eye-slash",
  clock: "bi-clock",
  trash: "bi-trash3",
  edit: "bi-pencil",
  shield: "bi-shield",
  alert: "bi-exclamation-triangle",
  search: "bi-search",
  copy: "bi-clipboard",
  copied: "bi-clipboard-check",
  chevronRight: "bi-chevron-right",
  chevronDown: "bi-chevron-down",
  chevronUp: "bi-chevron-up",
  arrowUpRight: "bi-arrow-up-right",
  arrowDown: "bi-arrow-down",
  reuse: "bi-arrow-counterclockwise",
  download: "bi-download",
  fileText: "bi-file-earmark-text",
  keyboard: "bi-keyboard",
  refresh: "bi-arrow-clockwise",
  sliders: "bi-sliders",
  globe: "bi-globe2",
  terminal: "bi-terminal",
  history: "bi-clock-history",
  lock: "bi-lock",
  unlock: "bi-unlock",
  pause: "bi-pause-fill",
  play: "bi-play-fill",
  layers: "bi-layers",
  diff: "bi-file-diff",
};

interface IconProps {
  name: IconName;
  size?: number;
  className?: string;
}

export function Icon({ name, size = 16, className }: IconProps) {
  if (name === "brand") {
    const classes = `brand-logo-glyph${className ? ` ${className}` : ""}`;
    return (
      <span
        className={classes}
        style={{ width: `${size}px`, height: `${size}px` }}
        aria-hidden="true"
      />
    );
  }
  const classes = `bi ${BI_CLASSES[name]} bi-icon${className ? ` ${className}` : ""}`;
  return (
    <i
      className={classes}
      style={{ fontSize: `${size}px` }}
      aria-hidden="true"
    />
  );
}
