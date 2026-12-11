import { useLayoutEffect, useRef, type KeyboardEvent, type RefObject } from "react";
import { Icon } from "../../components/Icon";
import { extractTargetUrl } from "../../lib/format";

interface Props {
  busy: boolean;
  stopping: boolean;
  input: string;
  setInput: (value: string) => void;
  inputRef?: RefObject<HTMLTextAreaElement | null>;
  onSubmit: () => void;
  onStartEngagement: () => void;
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
  onStartEngagement,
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
  const detectedUrl = !busy ? extractTargetUrl(input) : null;

  return (
    <footer className="composer-wrap">
      <div className="composer-shell">
        <textarea
          ref={resolvedRef}
          className="composer-input"
          value={input}
          onChange={(event) => setInput(event.target.value)}
          onKeyDown={onKeyDown}
          placeholder="Discuss a bug bounty program, paste a brief URL, or guide the agent…"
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
            <>
              {detectedUrl && (
                <button
                  className="button small composer-start-btn"
                  type="button"
                  title={`Start a brief-intake session directly from ${detectedUrl} (or press Enter to discuss with the agent first)`}
                  onClick={onStartEngagement}
                >
                  <Icon name="globe" size={14} />
                  <span>Quick brief</span>
                </button>
              )}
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
            </>
          )}
        </div>
      </div>
    </footer>
  );
}
