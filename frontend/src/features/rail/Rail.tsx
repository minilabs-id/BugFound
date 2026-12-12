import { Icon } from "../../components/Icon";
import { budgetTone, formatBudget, formatCompactCount, formatCount, type BudgetTone } from "../../lib/format";
import type {
  ApprovalSummary,
  BudgetStatus,
  FindingSummary,
  InvestigationView,
} from "../../lib/types";
import { ApprovalCard } from "../approvals/ApprovalCard";

interface Props {
  open: boolean;
  findings: FindingSummary[];
  approvals: ApprovalSummary[];
  budget: BudgetStatus | null;
  investigation: InvestigationView | null;
  onFocusApproval: (approvalId: string) => void;
  onSelectFinding: (finding: FindingSummary) => void;
  onToggle: () => void;
  onOpenReport: () => void;
  hasReport: boolean;
}

function metricValue(used: number, max: number, compact = false): string {
  if (max === 0) return compact ? formatCompactCount(used) : formatCount(used);
  if (compact) return `${formatCompactCount(used)} / ${formatCompactCount(max)}`;
  return `${formatCount(used)} / ${formatBudget(max)}`;
}

function toneClass(tone: BudgetTone): string {
  return tone === "normal" ? "" : ` is-${tone}`;
}

export function Rail({
  open,
  findings,
  approvals,
  budget,
  investigation,
  onFocusApproval,
  onSelectFinding,
  onToggle,
  onOpenReport,
  hasReport,
}: Props) {
  if (!open) return null;

  return (
    <aside className="rail" aria-label="Session details">
      <div className="rail-header">
        <span className="rail-header-title">Inspector</span>
        <button
          type="button"
          className="icon-button ghost"
          title="Hide inspector (Ctrl+J)"
          aria-label="Hide session rail"
          onClick={onToggle}
        >
          <Icon name="close" size={15} />
        </button>
      </div>

      <div className="rail-scroll">
        <section className="rail-section">
          <div className="rail-section-head">
            <h2 className="rail-title">Session usage</h2>
          </div>
          <div className="rail-metrics">
            <div className="rail-metric">
              <span className="rail-metric-label">Steps</span>
              <span className={`rail-metric-value${budget ? toneClass(budgetTone(budget.stepsUsed, budget.stepsMax)) : ""}`}>
                {budget ? metricValue(budget.stepsUsed, budget.stepsMax) : "—"}
              </span>
            </div>
            <div className="rail-metric">
              <span className="rail-metric-label">Tool calls</span>
              <span className={`rail-metric-value${budget ? toneClass(budgetTone(budget.toolCallsUsed, budget.toolCallsMax)) : ""}`}>
                {budget ? metricValue(budget.toolCallsUsed, budget.toolCallsMax) : "—"}
              </span>
            </div>
            <div className="rail-metric">
              <span className="rail-metric-label">Network</span>
              <span className={`rail-metric-value${budget ? toneClass(budgetTone(budget.networkCallsUsed, budget.networkCallsMax)) : ""}`}>
                {budget ? metricValue(budget.networkCallsUsed, budget.networkCallsMax) : "—"}
              </span>
            </div>
            <div className="rail-metric">
              <span className="rail-metric-label">Tokens</span>
              <span className={`rail-metric-value${budget ? toneClass(budgetTone(budget.tokensUsed, budget.tokensMax)) : ""}`}>
                {budget ? metricValue(budget.tokensUsed, budget.tokensMax, true) : "—"}
              </span>
            </div>
          </div>
          <button
            type="button"
            className="button rail-report-btn"
            onClick={onOpenReport}
            disabled={!hasReport}
          >
            <Icon name="fileText" size={14} />
            <span>Report &amp; audit</span>
          </button>
        </section>

        {investigation && (
          <section className="rail-section">
            <div className="rail-section-head">
              <h2 className="rail-title">Investigation</h2>
              <span className="section-count">{investigation.tlpLabel}</span>
            </div>
            <div className="rail-metrics">
              <div className="rail-metric">
                <span className="rail-metric-label">Phase</span>
                <span className="rail-metric-value">{investigation.phase}</span>
              </div>
              <div className="rail-metric">
                <span className="rail-metric-label">Catalog</span>
                <span className="rail-metric-value">{investigation.catalogVersion}</span>
              </div>
              <div className="rail-metric">
                <span className="rail-metric-label">Hypotheses</span>
                <span className="rail-metric-value">{investigation.openHypotheses}</span>
              </div>
              <div className="rail-metric">
                <span className="rail-metric-label">Coverage</span>
                <span className="rail-metric-value">{investigation.coverageRows}</span>
              </div>
            </div>
          </section>
        )}

        <section className="rail-section">
          <div className="rail-section-head">
            <h2 className="rail-title">Findings</h2>
            <span className="section-count">{findings.length}</span>
          </div>
          {findings.length ? (
            <div className="finding-list">
              {findings.map((finding) => (
                <button
                  type="button"
                  className="finding-row"
                  key={finding.id}
                  onClick={() => onSelectFinding(finding)}
                  aria-label={`Inspect finding ${finding.title}`}
                >
                  <span className="finding-row-head">
                    <span className="finding-title">{finding.title}</span>
                    <Icon name="arrowUpRight" size={12} className="finding-arrow" />
                  </span>
                  <span className="finding-meta">
                    <span className={`severity severity-${finding.severity.toLowerCase()}`}>
                      {finding.severity}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{finding.status}</span>
                    <span aria-hidden="true">·</span>
                    <span>{finding.verdict}</span>
                    {finding.tlpLabel && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>{finding.tlpLabel}</span>
                      </>
                    )}
                  </span>
                </button>
              ))}
            </div>
          ) : (
            <p className="rail-empty">No findings recorded for this session yet.</p>
          )}
        </section>

        {approvals.length > 0 && (
          <section className="rail-section">
            <div className="rail-section-head">
              <h2 className="rail-title">Pending approvals</h2>
              <span className="section-count">{approvals.length}</span>
            </div>
            <div className="rail-approval-list">
              {approvals.map((approval) => (
                <ApprovalCard
                  key={approval.id}
                  approval={approval}
                  onFocus={onFocusApproval}
                />
              ))}
            </div>
          </section>
        )}
      </div>
    </aside>
  );
}
