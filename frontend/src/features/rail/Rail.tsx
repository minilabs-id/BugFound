import { useCallback, useEffect, useState } from "react";
import { Icon } from "../../components/Icon";
import { auditEvents, investigationView, reportRead } from "../../lib/ipc";
import type { AuditEventView, FindingSummary, InvestigationView, ReportView } from "../../lib/types";

interface Props {
  sessionId: string | null;
  findings: FindingSummary[];
  /** Changes whenever a turn ends, so the evidence is read again. */
  epoch: number;
  onClose: () => void;
}

type Tab = "findings" | "report" | "trace";

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

function isVerified(finding: FindingSummary): boolean {
  return /proven|confirmed/i.test(finding.verdict) || finding.status === "validated";
}

/** Proven findings first, then by severity — the report's reading order. */
function sortedFindings(
  findings: FindingSummary[],
  verified: (finding: FindingSummary) => boolean,
): FindingSummary[] {
  return [...findings].sort((a, b) => {
    const av = verified(a) ? 0 : 1;
    const bv = verified(b) ? 0 : 1;
    if (av !== bv) return av - bv;
    return (
      (SEVERITY_RANK[a.severity.toLowerCase()] ?? 99) -
      (SEVERITY_RANK[b.severity.toLowerCase()] ?? 99)
    );
  });
}

/** One line, capped, for inline error text in a narrow panel. */
function summaryLine(text: string, limit = 90): string {
  const first = (text ?? "").split("\n")[0].trim();
  return first.length > limit ? `${first.slice(0, limit)}…` : first;
}

/**
 * Session rail: the evidence the operator needs to judge a run.
 *
 * Findings come from the session projection; the investigation state, report,
 * and audit trace are read on demand from the store, so a large trace costs
 * nothing until it is asked for. These are the only evidence surfaces in the
 * app, which is why they live here and not in the composer or the sidebar.
 */
export function Rail({ sessionId, findings, epoch, onClose }: Props) {
  const [tab, setTab] = useState<Tab>("findings");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [investigation, setInvestigation] = useState<InvestigationView | null>(null);
  const [report, setReport] = useState<ReportView | null>(null);
  const [trace, setTrace] = useState<AuditEventView[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    if (!sessionId) {
      setInvestigation(null);
      setReport(null);
      setTrace(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [view, events] = await Promise.all([
        investigationView(sessionId).catch(() => null),
        auditEvents(sessionId, 50).catch(() => [] as AuditEventView[]),
      ]);
      setInvestigation(view);
      setTrace(events);
      // A missing report is a normal state, not a failure: many sessions never
      // reach finalisation, so only a real IPC error is surfaced.
      setReport(await reportRead(sessionId).catch(() => null));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setLoading(false);
    }
  }, [sessionId]);

  useEffect(() => {
    void load();
  }, [load, epoch]);

  return (
    <aside className="rail" aria-label="Session details">
      <div className="rail-header">
        <div className="segmented rail-tabs" role="tablist" aria-label="Session evidence">
          {(["findings", "report", "trace"] as Tab[]).map((value) => (
            <button
              key={value}
              type="button"
              role="tab"
              id={`rail-tab-${value}`}
              aria-selected={tab === value}
              aria-controls={`rail-panel-${value}`}
              className={tab === value ? "is-active" : ""}
              onClick={() => setTab(value)}
            >
              {value === "findings" ? "Findings" : value === "report" ? "Report" : "Trace"}
            </button>
          ))}
        </div>
        <button
          type="button"
          className="icon-button ghost"
          title="Hide rail (Ctrl+J)"
          aria-label="Hide session rail"
          onClick={onClose}
        >
          <Icon name="close" size={14} />
        </button>
      </div>

      {error && (
        <p className="rail-error" role="alert">
          {summaryLine(error)}
          <button type="button" className="text-button" onClick={() => void load()}>
            Retry
          </button>
        </p>
      )}

      {tab === "findings" && (
        <section
          className="rail-card"
          role="tabpanel"
          id="rail-panel-findings"
          aria-labelledby="rail-tab-findings"
        >
          <h2 className="rail-title">
            <Icon name="finding" size={13} /> Findings
            {findings.length > 0 && <span className="rail-count">{findings.length}</span>}
          </h2>
          {findings.length > 0 && (
            <div className="severity-filter" role="group" aria-label="Filter by severity">
              {["all", "critical", "high", "medium", "low"].map((severity) => {
                const count =
                  severity === "all"
                    ? findings.length
                    : findings.filter(
                        (finding) => finding.severity.toLowerCase() === severity,
                      ).length;
                if (severity !== "all" && count === 0) return null;
                return (
                  <button
                    key={severity}
                    type="button"
                    className={`severity-chip${severityFilter === severity ? " is-active" : ""}`}
                    aria-pressed={severityFilter === severity}
                    onClick={() => setSeverityFilter(severity)}
                  >
                    {severity === "all" ? "All" : severity} {count}
                  </button>
                );
              })}
            </div>
          )}
          {findings.length ? (
            sortedFindings(findings, isVerified)
              .filter(
                (finding) =>
                  severityFilter === "all" ||
                  finding.severity.toLowerCase() === severityFilter,
              )
              .map((finding) => (
              <details className="finding-row" key={finding.id}>
                <summary>
                  <span className="finding-title">{finding.title}</span>
                  <span className="finding-verdict">
                    <span className={`severity severity-${finding.severity.toLowerCase()}`}>
                      {finding.severity}
                    </span>{" "}
                    {finding.status} · {finding.verdict}
                  </span>
                  <span className="finding-tlp">
                    {finding.confidence && `confidence ${finding.confidence}`}
                    {finding.confidence && finding.tlpLabel && " · "}
                    {finding.tlpLabel}
                  </span>
                </summary>
                <div className="finding-detail">
                  <span>id {finding.id.slice(0, 12)}…</span>
                  <span>status {finding.status}</span>
                  <span>verdict {finding.verdict}</span>
                  {finding.confidence && <span>confidence {finding.confidence}</span>}
                  {finding.tlpLabel && <span>{finding.tlpLabel}</span>}
                  <span>catalog {finding.catalogVersion}</span>
                </div>
              </details>
            ))
          ) : (
            <p className="rail-empty">No findings yet.</p>
          )}
        </section>
      )}

      {tab === "report" && (
        <section
          className="rail-card"
          role="tabpanel"
          id="rail-panel-report"
          aria-labelledby="rail-tab-report"
        >
          <h2 className="rail-title">
            <Icon name="file" size={13} /> Report
          </h2>
          {loading ? (
            <p className="rail-empty">Loading…</p>
          ) : report ? (
            <>
              <p className="rail-path mono" title={report.path}>
                {report.path}
              </p>
              <pre className="rail-report">
                <code>{report.text}</code>
              </pre>
            </>
          ) : (
            <p className="rail-empty">No report for this session yet.</p>
          )}
        </section>
      )}

      {tab === "trace" && (
        <section
          className="rail-card"
          role="tabpanel"
          id="rail-panel-trace"
          aria-labelledby="rail-tab-trace"
        >
          <h2 className="rail-title">
            <Icon name="core" size={13} /> Investigation
          </h2>
          {investigation ? (
            <dl className="rail-meta">
              <dt>Phase</dt>
              <dd>{investigation.phase || "—"}</dd>
              <dt>Revision</dt>
              <dd>{investigation.revision}</dd>
              <dt>Plan steps</dt>
              <dd>{investigation.planSteps}</dd>
              <dt>Open hypotheses</dt>
              <dd>{investigation.openHypotheses}</dd>
              <dt>Coverage rows</dt>
              <dd>{investigation.coverageRows}</dd>
              <dt>TLP</dt>
              <dd>{investigation.tlpLabel || "—"}</dd>
            </dl>
          ) : (
            <p className="rail-empty">No investigation state.</p>
          )}

          <h2 className="rail-title">
            <Icon name="clock" size={13} /> Audit trace
          </h2>
          {trace && trace.length ? (
            trace.map((event, index) => (
              <details className="trace-row" key={`${event.stepId}-${index}`}>
                <summary>
                  <span className="mono">{event.kind}</span>
                  <span className="activity-meta">{event.actor}</span>
                </summary>
                <pre className="trace-detail">
                  <code>{event.payloadJson}</code>
                </pre>
              </details>
            ))
          ) : (
            <p className="rail-empty">No audit events.</p>
          )}
        </section>
      )}
    </aside>
  );
}
