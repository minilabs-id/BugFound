import { Icon } from "../../components/Icon";
import type { ApprovalSummary, FindingSummary } from "../../lib/types";
import { ApprovalCard } from "../approvals/ApprovalCard";

interface Props {
  open: boolean;
  findings: FindingSummary[];
  approvals: ApprovalSummary[];
  decide: (approval: ApprovalSummary, decision: "approve" | "deny") => void;
  onToggle: () => void;
  onOpenReport: () => void;
  hasReport: boolean;
}

export function Rail({ open, findings, approvals, decide, onToggle, onOpenReport, hasReport }: Props) {
  if (!open) return null;

  return (
    <aside className="rail" aria-label="Session details">
      <div className="rail-header">
        <span className="section-label">Session</span>
        <button type="button" className="icon-button ghost" title="View report" aria-label="View report" onClick={onOpenReport} disabled={!hasReport}>
          <Icon name="finding" size={14} />
        </button>
        <button
          type="button"
          className="icon-button ghost"
          title="Hide session rail"
          aria-label="Hide session rail"
          onClick={onToggle}
        >
          <Icon name="close" size={14} />
        </button>
      </div>

      <section className="rail-card">
        <h2 className="rail-title"><Icon name="finding" size={13} /> Findings</h2>
        {findings.length ? findings.map((finding) => (
          <div className="finding-row" key={finding.id}>
            <span className="finding-title">{finding.title}</span>
            <span className="finding-verdict">
              <span className={`severity severity-${finding.severity.toLowerCase()}`}>{finding.severity}</span>
              {" · "}{finding.status} · {finding.verdict}
            </span>
            {finding.tlpLabel && <span className="finding-tlp">{finding.tlpLabel}</span>}
          </div>
        )) : <p className="rail-empty">No findings yet.</p>}
      </section>

      <section className="rail-card">
        <h2 className="rail-title"><Icon name="alert" size={13} /> Needs a decision</h2>
        {approvals.length ? approvals.map((approval) => (
          <ApprovalCard key={approval.id} approval={approval} decide={decide} />
        )) : <p className="rail-empty">Nothing waiting.</p>}
      </section>
    </aside>
  );
}
