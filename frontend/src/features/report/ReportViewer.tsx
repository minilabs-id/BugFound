import { useEffect, useState } from "react";
import { Dialog } from "../../components/Dialog";
import { Icon } from "../../components/Icon";
import { auditEvents, reportRead } from "../../lib/ipc";
import { errorMessage } from "../../lib/runtimeEvents";
import type { AuditEventView } from "../../lib/types";
import { MessageText } from "../timeline/MessageText";

interface Props {
  sessionId: string;
  onClose: () => void;
}

type ViewerTab = "report" | "audit";
type ReportMode = "preview" | "raw";

/** Read-only Markdown report & tamper-evident audit trail viewer. */
export function ReportViewer({ sessionId, onClose }: Props) {
  const [tab, setTab] = useState<ViewerTab>("report");
  const [reportMode, setReportMode] = useState<ReportMode>("preview");
  const [report, setReport] = useState<{ path: string; text: string } | null>(null);
  const [events, setEvents] = useState<AuditEventView[]>([]);
  const [loadState, setLoadState] = useState<"loading" | "ready" | "empty" | "error">("loading");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    setLoadState("loading");
    setCopied(false);

    Promise.allSettled([reportRead(sessionId), auditEvents(sessionId, 50)]).then(([repResult, audResult]) => {
      if (!active) return;
      if (audResult.status === "fulfilled") {
        setEvents(audResult.value);
      } else {
        setEvents([]);
      }
      if (repResult.status === "fulfilled") {
        setReport(repResult.value);
        setLoadState("ready");
      } else {
        setReport(null);
        const msg = errorMessage(repResult.reason);
        if (/no report/i.test(msg)) {
          setLoadState("empty");
          setError("");
        } else {
          setError(msg);
          setLoadState("error");
        }
      }
    });

    return () => { active = false; };
  }, [sessionId]);

  const copyReport = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(report.text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard denials in restricted contexts.
    }
  };

  const downloadReport = () => {
    if (!report) return;
    const blob = new Blob([report.text], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${sessionId}-report.md`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <Dialog title="Engagement report" onClose={onClose} className="report-dialog">
      <div className="dialog-header">
        <div className="dialog-title">
          <Icon name={tab === "report" ? "fileText" : "history"} size={16} />
          <h2>{tab === "report" ? "Engagement report" : "Audit trail"}</h2>
        </div>
        <button type="button" className="icon-button ghost" aria-label="Close report" onClick={onClose}>
          <Icon name="close" size={16} />
        </button>
      </div>

      <div className="dialog-tabs-wrap">
        <div className="segmented dialog-tabs" role="tablist" aria-label="Report views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "report"}
            className={tab === "report" ? "is-active" : ""}
            onClick={() => setTab("report")}
          >
            <Icon name="fileText" size={13} />
            <span>Report</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "audit"}
            className={tab === "audit" ? "is-active" : ""}
            onClick={() => setTab("audit")}
          >
            <Icon name="history" size={13} />
            <span>Audit trail ({events.length})</span>
          </button>
        </div>
      </div>

      <div className="dialog-body report-dialog-body">
        {tab === "report" ? (
          <div className="report-body">
            {loadState === "loading" && <p className="form-status">Loading report…</p>}
            {loadState === "empty" && (
              <div className="report-empty-state">
                <span className="report-empty-icon"><Icon name="fileText" size={20} /></span>
                <h3>No report generated yet</h3>
                <p>
                  This engagement has not produced a canonical Markdown report yet. Continue the investigation or check the Audit trail tab for recorded events.
                </p>
              </div>
            )}
            {loadState === "error" && (
              <p className="form-status err">
                <Icon name="alert" size={13} /> {error}
              </p>
            )}
            {loadState === "ready" && report && (
              <>
                <div className="report-bar">
                  <span className="report-path" title={report.path}>{report.path}</span>
                  <div className="report-bar-actions">
                    <div className="segmented report-mode-toggle" role="group" aria-label="Report display mode">
                      <button
                        type="button"
                        className={reportMode === "preview" ? "is-active" : ""}
                        onClick={() => setReportMode("preview")}
                      >
                        Preview
                      </button>
                      <button
                        type="button"
                        className={reportMode === "raw" ? "is-active" : ""}
                        onClick={() => setReportMode("raw")}
                      >
                        Raw
                      </button>
                    </div>
                    <button type="button" className="button small" onClick={() => void copyReport()}>
                      <Icon name={copied ? "copied" : "copy"} size={13} />
                      <span>{copied ? "Copied" : "Copy"}</span>
                    </button>
                    <button type="button" className="button small" onClick={downloadReport}>
                      <Icon name="download" size={13} />
                      <span>Download .md</span>
                    </button>
                  </div>
                </div>
                {reportMode === "preview" ? (
                  <div className="report-rendered">
                    <MessageText text={report.text} />
                  </div>
                ) : (
                  <pre className="report-pre">{report.text}</pre>
                )}
              </>
            )}
          </div>
        ) : (
          <div className="audit-list">
            {events.length ? (
              events.map((event, idx) => (
                <div className="audit-row" key={`${event.stepId}-${idx}`}>
                  <div className="audit-row-head">
                    <span className="audit-kind mono">{event.kind}</span>
                    <span className="audit-meta mono">
                      {event.actor} · {event.stepId}
                    </span>
                  </div>
                  <pre className="audit-payload">{event.payloadJson}</pre>
                </div>
              ))
            ) : (
              <div className="report-empty-state">
                <span className="report-empty-icon"><Icon name="history" size={20} /></span>
                <h3>No audit events yet</h3>
                <p>Scope locks, tool approvals, and verified findings will appear here as tamper-evident entries.</p>
              </div>
            )}
          </div>
        )}
      </div>
    </Dialog>
  );
}
