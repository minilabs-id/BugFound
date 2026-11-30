import { Icon } from "../../components/Icon";
import type { BudgetStatus } from "../../lib/types";
import type { KeyboardEvent } from "react";
import { ControlRow } from "./ControlRow";

interface Props {
  mode: string;
  models: string[];
  model: string | null;
  budget: BudgetStatus | null;
  busy: boolean;
  stopping: boolean;
  input: string;
  setInput: (value: string) => void;
  onModeChange: (mode: string) => void;
  onModelChange: (model: string) => void;
  onSubmit: () => void;
  onStartEngagement: () => void;
  onSteer: () => void;
  onStop: () => void;
  onOpenSettings: () => void;
}

export function Composer({
  mode,
  models,
  model,
  budget,
  busy,
  stopping,
  input,
  setInput,
  onModeChange,
  onModelChange,
  onSubmit,
  onStartEngagement,
  onSteer,
  onStop,
  onOpenSettings,
}: Props) {
  const onKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      // While a turn runs, Enter steers it; it never starts a second turn.
      if (busy) onSteer();
      else onSubmit();
    }
    if (event.key === "Escape" && busy) {
      event.preventDefault();
      onStop();
    }
  };

  return (
    <footer className="composer">
      <ControlRow
        mode={mode}
        models={models}
        model={model}
        budget={budget}
        onModeChange={onModeChange}
        onModelChange={onModelChange}
        onOpenSettings={onOpenSettings}
      />
      <div className="composer-box">
        <textarea
          className="composer-input"
          value={input}
          onChange={(event) => setInput(event.target.value)}
          onKeyDown={onKeyDown}
          placeholder="Message BugFound…"
          aria-label="Message BugFound"
          rows={2}
        />
        <div className="composer-actions">
          <button
            className={`icon-button ${busy ? "danger" : "primary"}`}
            type="button"
            title={stopping ? "Stopping" : busy ? "Stop (Esc)" : "Send (Enter)"}
            aria-label={stopping ? "Stopping session" : busy ? "Stop session" : "Send message"}
            onClick={busy ? onStop : onSubmit}
            disabled={stopping || (!busy && !input.trim())}
          >
            <Icon name={busy ? "stop" : "send"} size={16} />
          </button>
          <button
            className="icon-button"
            type="button"
            title="Start engagement from this URL"
            aria-label="Start engagement"
            onClick={onStartEngagement}
            disabled={busy || !input.trim()}
          >
            <Icon name="target" size={16} />
          </button>
          <button
            className="icon-button"
            type="button"
            title="Steer the running turn (Enter)"
            aria-label="Steer running turn"
            onClick={onSteer}
            disabled={!busy || !input.trim()}
          >
            <Icon name="steer" size={16} />
          </button>
        </div>
      </div>
    </footer>
  );
}
