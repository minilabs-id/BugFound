import { useState } from "react";
import { Icon } from "../../components/Icon";
import type { ApprovalSummary } from "../../lib/types";

interface Props {
  approval: ApprovalSummary;
  decide?: (approval: ApprovalSummary, decision: "approve" | "deny") => void;
  onFocus?: (approvalId: string) => void;
  highlighted?: boolean;
  /** Inline cards show interactive payload + Approve/Deny; rail cards stay click-to-focus summaries. */
  inline?: boolean;
}

function expiryLabel(value: string | null): string | null {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return `Expires ${date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
}

export function ApprovalCard({
  approval,
  decide,
  onFocus,
  highlighted = false,
  inline = false,
}: Props) {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);
  const expires = expiryLabel(approval.expiresAt);
  const lineCount = approval.argsRedacted.split("\n").length;
  const isLongPayload = lineCount > 6 || approval.argsRedacted.length > 260;

  const copyPayload = async () => {
    try {
      await navigator.clipboard.writeText(approval.argsRedacted);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Ignore clipboard denials in restricted contexts.
    }
  };

  if (!inline) {
    return (
      <button
        type="button"
        className="rail-approval-item"
        onClick={() => onFocus?.(approval.id)}
        aria-label={`Jump to approval for ${approval.tool} in timeline`}
      >
        <div className="approval-top">
          <span className="approval-tool">
            <Icon name="alert" size={13} />
            <span className="mono">{approval.tool}</span>
          </span>
          <span className="approval-risk">{approval.risk}</span>
        </div>
        {approval.reason && <div className="rail-approval-reason">{approval.reason}</div>}
        <div className="rail-approval-foot">
          <span className="approval-meta">
            {expires ?? "Awaiting review"}
          </span>
          <span className="rail-approval-cta">
            <span>Review</span>
            <Icon name="arrowUpRight" size={12} />
          </span>
        </div>
      </button>
    );
  }

  return (
    <div
      id={`approval-${approval.id}`}
      className={`approval-card approval-inline${highlighted ? " is-highlighted" : ""}`}
    >
      <div className="approval-top">
        <div className="approval-tool">
          <Icon name="alert" size={14} />
          <span>Approval required</span>
          <span aria-hidden="true">·</span>
          <span className="mono">{approval.tool}</span>
        </div>
        <span className="approval-risk">{approval.risk} risk</span>
      </div>
      {approval.reason && <div className="approval-reason">{approval.reason}</div>}

      <div className="approval-payload-wrap">
        <div className="approval-payload-bar">
          <span className="approval-payload-label">Request payload</span>
          <div className="approval-payload-tools">
            <button
              type="button"
              className="approval-mini-btn"
              onClick={() => void copyPayload()}
              aria-label="Copy request payload"
            >
              <Icon name={copied ? "copied" : "copy"} size={12} />
              <span>{copied ? "Copied" : "Copy"}</span>
            </button>
            {isLongPayload && (
              <button
                type="button"
                className="approval-mini-btn"
                aria-expanded={expanded}
                onClick={() => setExpanded((current) => !current)}
              >
                <Icon name={expanded ? "chevronUp" : "chevronDown"} size={12} />
                <span>{expanded ? "Collapse" : "Expand"}</span>
              </button>
            )}
          </div>
        </div>
        <pre className={`approval-args${expanded ? " is-expanded" : ""}`}>{approval.argsRedacted}</pre>
      </div>

      <div className="approval-footer">
        <div className="approval-meta">
          {expires && <span>{expires}</span>}
        </div>
        {decide && (
          <div className="approval-actions">
            <button
              type="button"
              className="button small"
              onClick={() => decide(approval, "deny")}
            >
              <Icon name="close" size={12} />
              <span>Deny</span>
            </button>
            <button
              type="button"
              className="button primary small"
              onClick={() => decide(approval, "approve")}
            >
              <Icon name="check" size={12} />
              <span>Approve</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

