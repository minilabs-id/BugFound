import { useEffect, useRef } from "react";
import { Icon } from "../../components/Icon";
import type { BudgetStatus } from "../../lib/types";
import { looksLikeTargetUrl } from "../../lib/format";
import type { KeyboardEvent } from "react";
import { ComposerFooter } from "./ComposerFooter";

interface Props {
  mode: string;
  models: string[];
  model: string | null;
  budget: BudgetStatus | null;
  busy: boolean;
  stopping: boolean;
  /** False while the app is still handshaking; nothing can be sent yet. */
  connected: boolean;
  /** A turn is running, but in another session than the one on screen. */
  busyElsewhere: boolean;
  input: string;
  setInput: (value: string) => void;
  onModeChange: (mode: string) => void;
  onModelChange: (model: string) => void;
  onSubmit: () => void;
  onSteer: () => void;
  onStop: () => void;
}

const MAX_HEIGHT = 200;

/**
 * One input, one action, and a footer that describes the next turn.
 * Enter sends (or steers a running turn), Escape stops, a bare target URL asks
 * for confirmation before it starts an engagement, and the single button
 * becomes Stop while busy.
 */
export function Composer({
  mode,
  models,
  model,
  budget,
  busy,
  stopping,
  connected,
  busyElsewhere,
  input,
  setInput,
  onModeChange,
  onModelChange,
  onSubmit,
  onSteer,
  onStop,
}: Props) {
  const inputRef = useRef<HTMLTextAreaElement>(null);

  // The box height is owned by CSS (one-line 36px, `field-sizing: content`
  // where supported). No JS measurement: scrollHeight in the webview proved
  // to inflate the composer into a tall empty hole on load.
  useEffect(() => {
    const node = inputRef.current;
    if (!node) return;
    if (!input.includes("\n")) {
      node.style.height = "";
      return;
    }
    node.style.height = "auto";
    node.style.height = `${Math.min(node.scrollHeight, MAX_HEIGHT)}px`;
  }, [input]);

  useEffect(() => {
    if (connected) inputRef.current?.focus();
  }, [connected]);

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

  const disabled = !connected;
  // A bare target URL never starts quietly: the draft is labelled as an
  // engagement before Enter asks for confirmation.
  const targetHost = !busy && looksLikeTargetUrl(input)
    ? (() => {
        try {
          return new URL(input.trim()).host;
        } catch {
          return input.trim();
        }
      })()
    : null;
  const placeholder = disabled
    ? "Connecting to the core…"
    : busyElsewhere
      ? "A turn is running in another session — open it to steer…"
      : busy
        ? "Steer the running turn, or press Esc to stop…"
        : "Message BugFound, or paste a target URL to start an engagement…";

  return (
    <footer className="composer">
      <div className={`composer-box${disabled ? " is-disabled" : ""}`}>
        {targetHost && (
          <div className="engagement-chip" role="status">
            <Icon name="target" size={13} />
            <span>
              Engagement on <span className="engagement-host">{targetHost}</span> — Enter asks
              before it starts
            </span>
          </div>
        )}
        <textarea
          ref={inputRef}
          className="composer-input"
          value={input}
          onChange={(event) => setInput(event.target.value)}
          onKeyDown={onKeyDown}
          placeholder={placeholder}
          aria-label="Message BugFound"
          rows={1}
          disabled={disabled}
        />
        <div className="composer-actions">
          {busy && !busyElsewhere && input.trim() && (
            <button
              className="text-button"
              type="button"
              title="Send this as a steering instruction (Enter)"
              onClick={onSteer}
            >
              Steer
            </button>
          )}
          <button
            className={`icon-button ${busy ? "danger" : "primary"}`}
            type="button"
            title={stopping ? "Stopping" : busy ? "Stop (Esc)" : "Send (Enter)"}
            aria-label={stopping ? "Stopping session" : busy ? "Stop the running turn" : "Send message"}
            onClick={busy ? onStop : onSubmit}
            disabled={disabled || stopping || (!busy && !input.trim())}
          >
            <Icon name={busy ? "stop" : "send"} size={18} />
          </button>
        </div>
      </div>
      <ComposerFooter
        mode={mode}
        models={models}
        model={model}
        tokensUsed={budget ? budget.tokensUsed : null}
        tokensMax={budget ? budget.tokensMax : null}
        disabled={disabled}
        onModeChange={onModeChange}
        onModelChange={onModelChange}
      />
    </footer>
  );
}
