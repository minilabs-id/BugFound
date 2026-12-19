import { useLayoutEffect, useRef, type KeyboardEvent, type RefObject } from "react";
import { Icon } from "../../components/Icon";

interface Props {
  busy: boolean;
  stopping: boolean;
  input: string;
  setInput: (value: string) => void;
  inputRef?: RefObject<HTMLTextAreaElement | null>;
  onSubmit: () => void;
  onSteer: () => void;
  onStop: () => void;
}

const MAX_COMPOSER_HEIGHT = 168;

export function Composer({
  busy,
  stopping,
  input,
  setInput,
  inputRef,
  onSubmit,
  onSteer,
  onStop,
}: Props) {
  const localRef = useRef<HTMLTextAreaElement | null>(null);
  const resolvedRef = inputRef ?? localRef;

  useLayoutEffect(() => {
    const el = resolvedRef.current;
    if (!el) return;
    el.style.height = "auto";
    const nextHeight = Math.min(el.scrollHeight, MAX_COMPOSER_HEIGHT);
    el.style.height = `${nextHeight}px`;
    el.style.overflowY = el.scrollHeight > MAX_COMPOSER_HEIGHT ? "auto" : "hidden";
  }, [input, resolvedRef]);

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

  const hasText = input.trim().length > 0;

  return (
    <footer className="composer-wrap">
      <div className="composer-shell">
        <textarea
          ref={resolvedRef}
          className="composer-input"
          value={input}
          onChange={(event) => setInput(event.target.value)}
          onKeyDown={onKeyDown}
          placeholder="Message BugFound — paste a policy URL or tell the agent what to do…"
          aria-label="Message BugFound"
          rows={1}
        />
        <div className="composer-actions">
          {busy ? (
            <>
              <button
                className="button small"
                type="button"
                title="Steer the running turn (Enter)"
                onClick={onSteer}
                disabled={!hasText}
              >
                <Icon name="steer" size={14} />
                <span>Steer</span>
              </button>
              <button
                className="icon-button danger"
                type="button"
                title={stopping ? "Stopping" : "Stop (Esc)"}
                aria-label={stopping ? "Stopping session" : "Stop session"}
                onClick={onStop}
                disabled={stopping}
              >
                <Icon name="stop" size={14} />
              </button>
            </>
          ) : (
            <button
              className="icon-button primary"
              type="button"
              title="Send (Enter)"
              aria-label="Send message"
              onClick={onSubmit}
              disabled={!hasText}
            >
              <Icon name="send" size={15} />
            </button>
          )}
        </div>
      </div>
    </footer>
  );
}
