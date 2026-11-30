import { Icon } from "../../components/Icon";
import type { ApprovalSummary } from "../../lib/types";

interface Props {
  approval: ApprovalSummary;
  decide: (approval: ApprovalSummary, decision: "approve" | "deny") => void;
  /** Inline cards omit the session line; the rail card always shows it. */
  inline?: boolean;
}

function expiryLabel(value: string | null): string | null {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return `expires ${date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
}

export function ApprovalCard({ approval, decide, inline = false }: Props) {
  const expires = expiryLabel(approval.expiresAt);
  return (
    <div className={`approval-card${inline ? " approval-inline" : ""}`}>
      <div className="approval-tool">
        <Icon name="alert" size={13} /> {approval.tool} · {approval.risk}
      </div>
      {approval.reason && <div className="approval-reason">{approval.reason}</div>}
      <div className="approval-args">{approval.argsRedacted}</div>
      <div className="approval-meta">
        {expires && <span>{expires}</span>}
        {!inline && <span className="mono">{approval.sessionId.slice(0, 8)}</span>}
      </div>
      <div className="approval-actions">
        <button
          type="button"
          className="button primary small"
          onClick={() => decide(approval, "approve")}
        >
          <Icon name="check" size={13} /> Approve
        </button>
        <button type="button" className="button small" onClick={() => decide(approval, "deny")}>
          <Icon name="close" size={13} /> Deny
        </button>
      </div>
    </div>
  );
}
