import { useEffect, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import { formatTokens } from "../../lib/format";
import { Icon } from "../../components/Icon";

interface Props {
  mode: string;
  models: string[];
  model: string | null;
  tokensUsed: number | null;
  tokensMax: number | null;
  disabled?: boolean;
  onModeChange: (mode: string) => void;
  onModelChange: (model: string) => void;
}

/**
 * Everything that describes the next turn sits under the input: the approval
 * policy as one toggle, the model as a name that opens a list, and the tokens
 * this session has spent against its ceiling.
 *
 * The list takes real DOM focus (not just a highlight), so arrow keys, Enter,
 * and Escape reach it through the normal focus path and a screen reader
 * announces the option it is on.
 */
export function ComposerFooter({
  mode,
  models,
  model,
  tokensUsed,
  tokensMax,
  disabled = false,
  onModeChange,
  onModelChange,
}: Props) {
  const [open, setOpen] = useState(false);
  const [highlight, setHighlight] = useState(0);
  const wrapRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const optionRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const current = model ?? "";
  const options = ["", ...(current && !models.includes(current) ? [...models, current] : models)];

  useEffect(() => {
    if (!open) return;
    const onDown = (event: MouseEvent) => {
      if (!wrapRef.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  // Open the list with the current model selected, not the first entry.
  useEffect(() => {
    if (!open) return;
    const index = options.findIndex((option) => option === current);
    setHighlight(index >= 0 ? index : 0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  // Keep focus on the highlighted option while stepping with the arrow keys.
  useEffect(() => {
    if (!open) return;
    optionRefs.current[highlight]?.focus();
  }, [open, highlight]);

  const isAuto = mode === "full_auto";

  const close = (restoreFocus = true) => {
    setOpen(false);
    if (restoreFocus) triggerRef.current?.focus();
  };

  const pick = (value: string) => {
    close();
    if (value !== current) onModelChange(value);
  };

  const onTriggerKeyDown = (event: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp" || event.key === "Enter") {
      event.preventDefault();
      setOpen(true);
    }
  };

  const onListKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const step = event.key === "ArrowDown" ? 1 : -1;
      setHighlight((index) => Math.min(options.length - 1, Math.max(0, index + step)));
      return;
    }
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      pick(options[highlight] ?? "");
      return;
    }
    if (event.key === "Escape") {
      // Close the list only; a global Escape must not also stop a running turn.
      event.preventDefault();
      event.stopPropagation();
      close();
    }
  };

  const pressure = tokensMax && tokensUsed !== null && tokensMax > 0 ? tokensUsed / tokensMax : 0;

  return (
    <div className="composer-footer">
      <button
        type="button"
        className={`footer-pill${isAuto ? " is-auto" : ""}`}
        aria-pressed={isAuto}
        disabled={disabled}
        title={
          isAuto
            ? "Auto-approve: runs within the policy without per-call prompts. Click to require approval."
            : "Ask first: pauses before risky tool calls. Click to auto-approve."
        }
        onClick={() => onModeChange(isAuto ? "ask" : "full_auto")}
      >
        {isAuto ? "Auto-approve" : "Ask first"}
      </button>

      <div className="footer-model" ref={wrapRef}>
        <button
          type="button"
          ref={triggerRef}
          className="footer-pill"
          title="Change model (Ctrl+Shift+M)"
          aria-haspopup="listbox"
          aria-expanded={open}
          disabled={disabled}
          onClick={() => setOpen((value) => !value)}
          onKeyDown={onTriggerKeyDown}
        >
          {model || "Auto"}
          <Icon name="chevronDown" size={10} className="model-caret" />
        </button>
        {open && (
          <div
            className="model-popover"
            role="listbox"
            aria-label="Model"
            onKeyDown={onListKeyDown}
          >
            {options.map((option, index) => {
              const selected = option === current;
              return (
                <button
                  key={option || "auto"}
                  ref={(node) => {
                    optionRefs.current[index] = node;
                  }}
                  type="button"
                  role="option"
                  tabIndex={-1}
                  aria-selected={selected}
                  className={`${selected ? "is-active" : ""}${index === highlight ? " is-highlighted" : ""}`}
                  onMouseEnter={() => setHighlight(index)}
                  onClick={() => pick(option)}
                >
                  {option || "Auto (discovery)"}
                </button>
              );
            })}
          </div>
        )}
      </div>

      <span
        className={`footer-context${pressure > 0.9 ? " is-critical" : pressure > 0.8 ? " is-tight" : ""}`}
        title={
          tokensMax
            ? `${tokensUsed ?? 0} of ${tokensMax} tokens used by this session`
            : "Tokens spent by this session"
        }
      >
        {tokensMax ? (
          <span className="budget-meter" aria-hidden="true">
            <span
              className="budget-meter-fill"
              style={{ width: `${Math.min(100, Math.max(0, pressure * 100))}%` }}
            />
          </span>
        ) : null}
        {formatTokens(tokensUsed)}
        {tokensMax ? ` / ${formatTokens(tokensMax)}` : ""}
      </span>
    </div>
  );
}
