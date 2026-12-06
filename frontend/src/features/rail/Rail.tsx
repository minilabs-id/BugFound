import { Icon } from "../../components/Icon";
import type { FindingSummary } from "../../lib/types";

interface Props {
  open: boolean;
  findings: FindingSummary[];
}

/**
 * Session rail. Approvals live inline in the timeline next to the message they
 * belong to, so this panel carries findings only — one surface per fact.
 */
export function Rail({ open, findings }: Props) {
  if (!open) return null;

  return (
    <aside className="rail" aria-label="Session details">
      <div className="rail-header">
        <span className="section-label">Session</span>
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
    </aside>
  );
}
