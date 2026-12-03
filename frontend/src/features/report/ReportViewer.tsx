import { useEffect, useState } from "react";
import { Dialog } from "../../components/Dialog";
import { Icon } from "../../components/Icon";
import { reportRead } from "../../lib/ipc";
import { errorMessage } from "../../lib/runtimeEvents";

interface Props {
  sessionId: string;
  onClose: () => void;
}

/** Read-only Markdown report viewer. Reports are never editable in the UI. */
export function ReportViewer({ sessionId, onClose }: Props) {
  const [report, setReport] = useState<{ path: string; text: string } | null>(null);
  const [loadState, setLoadState] = useState<"loading" | "ready" | "error">("loading");
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    setLoadState("loading");
    reportRead(sessionId)
      .then((value) => {
        if (!active) return;
        setReport(value);
        setLoadState("ready");
      })
      .catch((reason: unknown) => {
        if (!active) return;
        setError(errorMessage(reason));
        setLoadState("error");
      });
    return () => { active = false; };
  }, [sessionId]);

  return (
    <Dialog title="Report" onClose={onClose}>
      <div className="dialog-header">
        <div className="dialog-title"><Icon name="finding" size={17} /><h2>Report</h2></div>
        <button type="button" className="icon-button ghost" aria-label="Close report" onClick={onClose}>
          <Icon name="close" size={16} />
        </button>
      </div>
      <div className="report-body">
        {loadState === "loading" && <p className="form-status">Loading report…</p>}
        {loadState === "error" && <p className="form-status err"><Icon name="alert" size={13} /> {error}</p>}
        {loadState === "ready" && report && (
          <>
            <p className="form-status ok"><Icon name="check" size={13} /> {report.path}</p>
            <pre className="report-pre">{report.text}</pre>
          </>
        )}
      </div>
    </Dialog>
  );
}
