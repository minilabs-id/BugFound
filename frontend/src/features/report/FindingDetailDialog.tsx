import { Dialog } from "../../components/Dialog";
import { Icon } from "../../components/Icon";
import type { FindingSummary } from "../../lib/types";

interface Props {
  finding: FindingSummary;
  onClose: () => void;
  onOpenReport: () => void;
}

/** Focused read-only detail dialog for a finding clicked in the Workspace panel. */
export function FindingDetailDialog({ finding, onClose, onOpenReport }: Props) {
  return (
    <Dialog title={finding.title} onClose={onClose} className="finding-dialog">
      <div className="dialog-header">
        <div className="dialog-title">
          <Icon name="finding" size={16} />
          <h2>Finding details</h2>
        </div>
        <button type="button" className="icon-button ghost" aria-label="Close finding details" onClick={onClose}>
          <Icon name="close" size={16} />
        </button>
      </div>

      <div className="dialog-body finding-detail-body">
        <div className="finding-detail-head">
          <h3 className="finding-detail-title">{finding.title}</h3>
          <span className="finding-detail-id mono">
            {finding.id}
            {finding.catalogVersion ? ` · ${finding.catalogVersion}` : ""}
          </span>
        </div>

        <div className="finding-detail-grid">
          <div className="finding-detail-cell">
            <span className="rail-metric-label">Severity</span>
            <span className={`finding-detail-value severity severity-${finding.severity.toLowerCase()}`}>
              {finding.severity}
            </span>
          </div>
          <div className="finding-detail-cell">
            <span className="rail-metric-label">Status</span>
            <span className="finding-detail-value">{finding.status}</span>
          </div>
          <div className="finding-detail-cell">
            <span className="rail-metric-label">Verdict</span>
            <span className="finding-detail-value">{finding.verdict}</span>
          </div>
          <div className="finding-detail-cell">
            <span className="rail-metric-label">Confidence</span>
            <span className="finding-detail-value">{finding.confidence || "—"}</span>
          </div>
          <div className="finding-detail-cell">
            <span className="rail-metric-label">Catalog</span>
            <span className="finding-detail-value mono">{finding.catalogVersion || "—"}</span>
          </div>
          <div className="finding-detail-cell">
            <span className="rail-metric-label">Classification</span>
            <span className="finding-detail-value mono">{finding.tlpLabel || "TLP:AMBER"}</span>
          </div>
        </div>

        {finding.evidence && (
          <div className="finding-detail-section">
            <span className="field-label">Evidence</span>
            <p className="finding-detail-copy">{finding.evidence}</p>
          </div>
        )}

        {finding.remediation && (
          <div className="finding-detail-section">
            <span className="field-label">Remediation</span>
            <p className="finding-detail-copy">{finding.remediation}</p>
          </div>
        )}

        {!finding.evidence && !finding.remediation && (
          <p className="finding-detail-note">
            Full evidence, reproduction steps, and remediation guidance are recorded in the session Markdown report and tamper-evident audit trail.
          </p>
        )}
      </div>

      <div className="dialog-actions">
        <button type="button" className="button" onClick={onClose}>Close</button>
        <button type="button" className="button primary" onClick={onOpenReport}>
          <Icon name="fileText" size={14} />
          <span>Open report &amp; audit</span>
        </button>
      </div>
    </Dialog>
  );
}
