import { Icon } from "../../components/Icon";
import type { SessionProfile } from "../../lib/types";

interface Props {
  profile: SessionProfile;
  locking: boolean;
  onLockAndStart: () => void;
  onReviewInDrawer: () => void;
}

export function ScopeProposalCard({
  profile,
  locking,
  onLockAndStart,
  onReviewInDrawer,
}: Props) {
  if (profile.scopeStatus === "locked" || profile.inScope.length === 0) {
    return null;
  }

  return (
    <section
      className="scope-proposal-card"
      aria-label="Scope and Rules of Engagement proposal"
    >
      <div className="scope-proposal-head">
        <div className="scope-proposal-title-wrap">
          <span className="scope-proposal-eyebrow">Scope & ROE Proposal</span>
          <h3 className="scope-proposal-title">
            {profile.programName || profile.programUrl || "Draft Session Scope"}
          </h3>
        </div>
        <span className="scope-proposal-meta mono tabular">
          Unlocked · {profile.tlpLabel} · {profile.maxRps} RPS
        </span>
      </div>

      <div className="scope-proposal-grid">
        <div className="scope-proposal-col">
          <span className="scope-proposal-col-label">In-Scope ({profile.inScope.length})</span>
          <ul className="scope-proposal-list mono">
            {profile.inScope.slice(0, 6).map((item) => (
              <li key={item}>{item}</li>
            ))}
            {profile.inScope.length > 6 && (
              <li className="muted">+{profile.inScope.length - 6} more</li>
            )}
          </ul>
        </div>

        <div className="scope-proposal-col">
          <span className="scope-proposal-col-label">
            Exclusions ({profile.outOfScope.length})
          </span>
          {profile.outOfScope.length > 0 ? (
            <ul className="scope-proposal-list mono muted">
              {profile.outOfScope.slice(0, 5).map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          ) : (
            <p className="scope-proposal-empty">None specified yet</p>
          )}
        </div>
      </div>

      <div className="scope-proposal-roe">
        <span className="mono">Methods: {profile.allowedMethods.join(", ")}</span>
        {profile.roeNotes && <p>{profile.roeNotes}</p>}
      </div>

      <div className="scope-proposal-actions">
        <button
          type="button"
          className="button small"
          onClick={onReviewInDrawer}
          disabled={locking}
        >
          <Icon name="sliders" size={13} />
          <span>Edit Scope & ROE</span>
        </button>
        <button
          type="button"
          className="button small primary"
          onClick={onLockAndStart}
          disabled={locking}
        >
          <Icon name="lock" size={13} />
          <span>{locking ? "Locking…" : "Lock Scope & Start Harness"}</span>
        </button>
      </div>
    </section>
  );
}
