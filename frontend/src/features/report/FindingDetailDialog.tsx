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
      <div className="dialog-header finding-dialog-head">
        <div className="finding-dialog-heading">
          <h2>{finding.title}</h2>
          <span className="finding-detail-id mono">
            {finding.id}
            {finding.catalogVersion ? ` · ${finding.catalogVersion}` : ""}
            {finding.tlpLabel ? ` · ${finding.tlpLabel}` : ""}
          </span>
        </div>
        <button type="button" className="icon-button ghost" aria-label="Close finding details" onClick={onClose}>
          <Icon name="close" size={16} />
        </button>
      </div>

      <div className="dialog-body finding-detail-body">
        <div className="finding-summary-row">
          <span className={`finding-summary-pill severity severity-${finding.severity.toLowerCase()}`}>
            {finding.severity}
          </span>
          <span className="finding-summary-pill">{finding.status}</span>
          <span className="finding-summary-pill">{finding.verdict}</span>
          <span className="finding-summary-pill">{finding.confidence || "No confidence"}</span>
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
            Full evidence, reproduction steps, and remediation are in the session report and audit trail.
          </p>
        )}
      </div>

      <div className="dialog-actions">
        <button type="button" className="button primary" onClick={onOpenReport}>
          <Icon name="fileText" size={14} />
          <span>Open report &amp; audit</span>
        </button>
      </div>
    </Dialog>
  );
}
