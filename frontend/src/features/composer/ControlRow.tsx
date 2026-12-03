import { Icon } from "../../components/Icon";
import { formatBudget, formatCount } from "../../lib/format";
import type { BudgetStatus } from "../../lib/types";

interface Props {
  mode: string;
  models: string[];
  model: string | null;
  budget: BudgetStatus | null;
  onModeChange: (mode: string) => void;
  onModelChange: (model: string) => void;
  onOpenSettings: () => void;
}

function ratio(used: number, max: number): string {
  if (max === 0) return `${formatCount(used)} / unlimited`;
  return `${formatCount(used)} / ${formatBudget(max)}`;
}

export function ControlRow({
  mode,
  models,
  model,
  budget,
  onModeChange,
  onModelChange,
  onOpenSettings,
}: Props) {
  const steps = budget ? ratio(budget.stepsUsed, budget.stepsMax) : "—";
  const tokens = budget ? ratio(budget.tokensUsed, budget.tokensMax) : "—";
  const detail = budget
    ? `Steps ${steps} · Tools ${ratio(budget.toolCallsUsed, budget.toolCallsMax)} · Network ${ratio(budget.networkCallsUsed, budget.networkCallsMax)} · Tokens ${tokens} · RPM ${formatBudget(budget.rpmMax)}`
    : "Budget unavailable";

  return (
    <div className="control-row">
      <div className="segmented compact" role="group" aria-label="Approval policy">
        <button
          type="button"
          className={mode === "ask" ? "is-active" : ""}
          title="Ask before risky tool calls"
          onClick={() => onModeChange("ask")}
        >
          <Icon name="shield" size={12} /> Ask
        </button>
        <button
          type="button"
          className={mode === "full_auto" ? "is-active" : ""}
          title="Run within the active policy without per-call prompts"
          onClick={() => onModeChange("full_auto")}
        >
          Full auto
        </button>
      </div>

      <label className="control-select">
        <Icon name="model" size={12} />
        <select
          aria-label="Model"
          value={model ?? ""}
          onChange={(event) => onModelChange(event.target.value)}
        >
          <option value="">Auto (discovery)</option>
          {models.map((id) => <option key={id} value={id}>{id}</option>)}
          {model && !models.includes(model) && <option value={model}>{model} (saved)</option>}
        </select>
      </label>

      <span className="budget-meter" title={detail} role="img" aria-label={`Budget: ${detail}`}>
        <Icon name="gauge" size={12} />
        <span className="mono">{steps}</span>
        {budget && budget.stepsMax > 0 && (
          <span
            className="budget-bar"
            aria-hidden="true"
            style={{ width: `${Math.min(100, (budget.stepsUsed / budget.stepsMax) * 100)}%` }}
          />
        )}
      </span>

      <button
        type="button"
        className="icon-button ghost"
        title="Open settings"
        aria-label="Open settings"
        onClick={onOpenSettings}
      >
        <Icon name="settings" size={14} />
      </button>
    </div>
  );
}
