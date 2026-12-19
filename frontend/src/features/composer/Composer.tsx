import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type RefObject,
} from "react";
import { Icon } from "../../components/Icon";
import { formatCompactCount, formatCount } from "../../lib/format";
import type { BudgetStatus } from "../../lib/types";

type ApprovalMode = "ask" | "full_auto";

interface Props {
  busy: boolean;
  stopping: boolean;
  input: string;
  setInput: (value: string) => void;
  inputRef?: RefObject<HTMLTextAreaElement | null>;
  onSubmit: () => void;
  onSteer: () => void;
  onStop: () => void;
  mode: string;
  onModeChange: (mode: ApprovalMode) => Promise<void>;
  modelLabel: string;
  onOpenModel: () => void;
  budget: BudgetStatus | null;
}

const MAX_COMPOSER_HEIGHT = 104;
const MIN_COMPOSER_HEIGHT = 40;

function limitLabel(used: number, max: number): string {
  return `${formatCount(used)} / ${max > 0 ? formatCount(max) : "unlimited"}`;
}

export function Composer({
  busy,
  stopping,
  input,
  setInput,
  inputRef,
  onSubmit,
  onSteer,
  onStop,
  mode,
  onModeChange,
  modelLabel,
  onOpenModel,
  budget,
}: Props) {
  const localRef = useRef<HTMLTextAreaElement | null>(null);
  const resolvedRef = inputRef ?? localRef;
  const modeMenuRef = useRef<HTMLDivElement | null>(null);
  const [modeMenuOpen, setModeMenuOpen] = useState(false);
  const [modeSaving, setModeSaving] = useState(false);
  const [confirmingAuto, setConfirmingAuto] = useState(false);

  const approvalMode: ApprovalMode = mode === "full_auto" ? "full_auto" : "ask";
  const modeLabel = approvalMode === "full_auto" ? "Full auto" : "Ask";

  useLayoutEffect(() => {
    const el = resolvedRef.current;
    if (!el) return;
    el.style.height = "auto";
    const nextHeight = Math.max(
      MIN_COMPOSER_HEIGHT,
      Math.min(el.scrollHeight, MAX_COMPOSER_HEIGHT),
    );
    el.style.height = `${nextHeight}px`;
    el.style.overflowY = el.scrollHeight > MAX_COMPOSER_HEIGHT ? "auto" : "hidden";
  }, [input, resolvedRef]);

  useEffect(() => {
    if (!modeMenuOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      const wrap = modeMenuRef.current;
      if (wrap && !wrap.contains(event.target as Node)) setModeMenuOpen(false);
    };
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        setModeMenuOpen(false);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown, true);
    };
  }, [modeMenuOpen]);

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

  const chooseMode = async (next: ApprovalMode) => {
    if (next === approvalMode) {
      setModeMenuOpen(false);
      return;
    }
    setModeSaving(true);
    try {
      await onModeChange(next);
    } catch {
      /* The parent surfaces the error in the composer status slot. */
    } finally {
      setModeSaving(false);
      setConfirmingAuto(false);
      setModeMenuOpen(false);
    }
  };

  const requestMode = (next: ApprovalMode) => {
    if (next === approvalMode) {
      setModeMenuOpen(false);
      return;
    }
    if (next === "full_auto") {
      setConfirmingAuto(true);
      return;
    }
    void chooseMode(next);
  };

  const hasText = input.trim().length > 0;

  const budgetLabel = budget
    ? `${formatCompactCount(budget.tokensUsed)}${
        budget.tokensMax > 0 ? ` / ${formatCompactCount(budget.tokensMax)}` : ""
      }`
    : null;
  const budgetTitle = budget
    ? `Estimated tokens: ${limitLabel(budget.tokensUsed, budget.tokensMax)} · Steps: ${limitLabel(
        budget.stepsUsed,
        budget.stepsMax,
      )} · Tool calls: ${limitLabel(budget.toolCallsUsed, budget.toolCallsMax)} · Network: ${limitLabel(
        budget.networkCallsUsed,
        budget.networkCallsMax,
      )}`
    : "";

  return (
    <div className="composer-box">
      <textarea
        ref={resolvedRef}
        className="composer-input"
        value={input}
        onChange={(event) => setInput(event.target.value)}
        onKeyDown={onKeyDown}
        placeholder="Message BugFound — paste a policy URL or describe the goal…"
        aria-label="Message BugFound"
        rows={1}
        spellCheck={false}
      />
      <div className="footer">
        <div className="footer-left">
          <div className="f-menu-wrap" ref={modeMenuRef}>
            <button
              type="button"
              className={`f-btn f-permmode${approvalMode === "full_auto" ? " is-auto" : ""}`}
              title="Approval policy — switch between Ask and Full auto"
              aria-label={`Approval policy: ${modeLabel}`}
              aria-expanded={modeMenuOpen}
              aria-controls="approval-policy-menu"
              disabled={modeSaving}
              onClick={() => {
                setConfirmingAuto(false);
                setModeMenuOpen((open) => !open);
              }}
            >
              <Icon name={approvalMode === "full_auto" ? "core" : "shield"} size={13} />
              <span>{modeLabel}</span>
            </button>
            {modeMenuOpen && (
              <div id="approval-policy-menu" className="f-menu" role="group" aria-label="Approval policy">
                {confirmingAuto ? (
                  <div className="f-menu-confirm" role="group" aria-label="Confirm Full auto">
                    <span className="f-menu-item-title">Switch to Full auto?</span>
                    <span className="f-menu-item-desc">
                      Tools can run without asking for approval. Scope, HTTP methods, rate limit,
                      and budgets still apply.
                    </span>
                    <div className="f-menu-confirm-actions">
                      <button
                        type="button"
                        className="button small"
                        onClick={() => setConfirmingAuto(false)}
                        disabled={modeSaving}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="button small primary"
                        onClick={() => void chooseMode("full_auto")}
                        disabled={modeSaving}
                      >
                        {modeSaving ? "Switching…" : "Switch to Full auto"}
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <button
                      type="button"
                      aria-pressed={approvalMode === "ask"}
                      className="f-menu-item"
                      disabled={modeSaving}
                      onClick={() => requestMode("ask")}
                    >
                      <span className="f-menu-item-title">
                        <span>Ask</span>
                        {approvalMode === "ask" && (
                          <Icon name="check" size={12} className="f-menu-check" />
                        )}
                      </span>
                      <span className="f-menu-item-desc">
                        Approve tools that need consent, such as scope lock and state-changing
                        requests.
                      </span>
                    </button>
                    <button
                      type="button"
                      aria-pressed={approvalMode === "full_auto"}
                      className="f-menu-item"
                      disabled={modeSaving}
                      onClick={() => requestMode("full_auto")}
                    >
                      <span className="f-menu-item-title">
                        <span>Full auto</span>
                        {approvalMode === "full_auto" && (
                          <Icon name="check" size={12} className="f-menu-check" />
                        )}
                      </span>
                      <span className="f-menu-item-desc">
                        Run within policy without prompts. Scope, method, and budget limits still
                        apply.
                      </span>
                    </button>
                  </>
                )}
              </div>
            )}
          </div>
          <button
            type="button"
            className="f-btn f-model"
            title={`Model: ${modelLabel} — click to change in Settings`}
            aria-label={`Model: ${modelLabel}. Change model`}
            onClick={onOpenModel}
          >
            <Icon name="model" size={13} />
            <span className="f-btn-label">{modelLabel}</span>
          </button>
        </div>
        <div className="footer-right">
          {budget && budgetLabel && (
            <span className="f-meta f-ctx" title={budgetTitle} aria-label={budgetTitle}>
              {budgetLabel}
            </span>
          )}
          {busy && hasText && (
            <button
              type="button"
              className="send-btn steer"
              title="Steer running turn (Enter)"
              aria-label="Steer running turn"
              onClick={onSteer}
            >
              <Icon name="steer" size={15} />
            </button>
          )}
          {busy ? (
            <button
              type="button"
              className="send-btn stop"
              title={stopping ? "Stopping…" : "Stop turn (Esc)"}
              aria-label={stopping ? "Stopping turn" : "Stop turn"}
              onClick={onStop}
              disabled={stopping}
            >
              <Icon name="stop" size={13} />
            </button>
          ) : (
            <button
              type="button"
              className="send-btn send"
              title="Send message (Enter)"
              aria-label="Send message"
              onClick={onSubmit}
              disabled={!hasText}
            >
              <Icon name="send" size={16} />
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
