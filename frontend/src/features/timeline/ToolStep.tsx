import { Icon } from "../../components/Icon";
import { formatTime } from "../../lib/format";
import type { TimelineItem } from "../../lib/types";

interface ToolStepMeta {
  tool: string;
  target: string | null;
  ok: boolean;
  detail: string;
}

function parseMeta(raw: string | null): ToolStepMeta | null {
  if (!raw) return null;
  try {
    const value = JSON.parse(raw) as Partial<ToolStepMeta>;
    if (typeof value.tool !== "string") return null;
    return {
      tool: value.tool,
      target: typeof value.target === "string" ? value.target : null,
      ok: value.ok !== false,
      detail: typeof value.detail === "string" ? value.detail : "",
    };
  } catch {
    return null;
  }
}

/**
 * One supervised tool call as a collapsible row. Closed shows the tool name,
 * target, outcome, and time; open shows the redacted detail. This is the
 * supervision surface: every engagement action is visible and inspectable.
 */
export function ToolStep({ item }: { item: TimelineItem }) {
  const meta = parseMeta(item.meta);
  const tool = meta?.tool ?? item.text;
  const target = meta?.target;
  const ok = meta?.ok !== false;
  // UX fix: the closed row carries a one-line outcome preview so supervision
  // does not require expanding every step.
  const preview = meta?.detail ? meta.detail.split("\n").find((line) => line.trim())?.trim() : undefined;

  return (
    <details className={`tool-step${ok ? "" : " is-failed"}`}>
      <summary>
        <Icon name={ok ? "check" : "close"} size={12} />
        <span className="tool-step-name">{tool}</span>
        {target && <span className="tool-step-target">{target}</span>}
        {preview && <span className="tool-step-preview">{preview}</span>}
        <span className="tool-step-state">{ok ? "ok" : "failed"}</span>
        {item.ts && <span className="activity-meta">{formatTime(item.ts)}</span>}
      </summary>
      <div className="tool-step-detail">
        {meta?.detail ? <pre>{meta.detail}</pre> : <p className="activity-meta">No detail recorded.</p>}
      </div>
    </details>
  );
}
