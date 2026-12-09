import { useState } from "react";
import { Icon } from "../../components/Icon";
import { formatTime } from "../../lib/format";
import type { ApprovalSummary } from "../../lib/types";

interface Props {
  approval: ApprovalSummary;
  decide: (approval: ApprovalSummary, decision: "approve" | "deny") => void;
  /** Inline cards omit the session line; the rail card always shows it. */
  inline?: boolean;
  /** True while this card's decision is in flight. */
  deciding?: boolean;
}

/**
 * A tool call waiting for a human. `risk` decides the tone: anything above
 * medium reads as a warning and gets the danger-styled approve button, because
 * a single click here is what lets the agent touch the target.
 */
export function ApprovalCard({ approval, decide, inline = false, deciding = false }: Props) {
  const [copied, setCopied] = useState(false);
  const expires = formatTime(approval.expiresAt);
  const highRisk = /high|critical/i.test(approval.risk);

  return (
    <div className={`approval-card${inline ? " approval-inline" : ""}${highRisk ? " is-risky" : ""}`}>
      <div className="approval-tool">
        <Icon name="alert" size={13} />
        <span>{approval.tool}</span>
        <span className={`severity severity-${approval.risk.toLowerCase()}`}>{approval.risk}</span>
      </div>
      {approval.reason && <div className="approval-reason">{approval.reason}</div>}
      <div className="approval-args">
        <pre>{approval.argsRedacted}</pre>
        <button
          type="button"
          className="icon-button ghost"
          title={copied ? "Copied" : "Copy arguments"}
          aria-label={copied ? "Copied" : "Copy arguments"}
          onClick={() => {
            void navigator.clipboard.writeText(approval.argsRedacted).then(() => {
              setCopied(true);
              window.setTimeout(() => setCopied(false), 1400);
            });
          }}
        >
          <Icon name={copied ? "check" : "copy"} size={13} />
        </button>
      </div>
      <div className="approval-meta">
        {expires && <span>expires {expires}</span>}
        {!inline && <span className="mono">{approval.sessionId.slice(0, 8)}</span>}
      </div>
      <div className="approval-actions">
        <button
          type="button"
          className={`button small ${highRisk ? "danger" : "primary"}`}
          onClick={() => decide(approval, "approve")}
          disabled={deciding}
        >
          <Icon name="check" size={13} /> Approve
        </button>
        <button
          type="button"
          className="button small"
          onClick={() => decide(approval, "deny")}
          disabled={deciding}
        >
          <Icon name="close" size={13} /> Deny
        </button>
      </div>
    </div>
  );
}
