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
  onReloadModels: () => void;
  onSubmit: () => void;
  onSteer: () => void;
  onStop: () => void;
}

/**
 * One input, one action. Enter sends a message (or steers the running turn),
 * a bare target URL starts an engagement, and the single button turns into
 * Stop while a turn runs — no second button for the same intent.
 */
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
  onReloadModels,
  onSubmit,
  onSteer,
  onStop,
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
        onReloadModels={onReloadModels}
      />
      <div className="composer-box">
        <textarea
          className="composer-input"
          value={input}
          onChange={(event) => setInput(event.target.value)}
          onKeyDown={onKeyDown}
          placeholder="Message BugFound, or paste a target URL to start an engagement…"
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
        </div>
      </div>
    </footer>
  );
}
