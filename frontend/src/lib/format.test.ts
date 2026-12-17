import { describe, expect, it } from "vitest";
import {
  budgetTone,
  extractTargetUrl,
  formatBudget,
  formatCompactCount,
  formatCount,
  parseBudgetInput,
  shouldShowInspector,
} from "./format";

describe("format helpers", () => {
  it("groups large counters", () => {
    expect(formatCount(1234567)).toBe("1,234,567");
  });

  it("renders unlimited budgets", () => {
    expect(formatBudget(0)).toBe("unlimited");
    expect(formatBudget(20)).toBe("20");
  });

  it("parses budgets without emitting unsafe integers", () => {
    expect(parseBudgetInput("")).toBe(0);
    expect(parseBudgetInput("-5")).toBe(0);
    expect(parseBudgetInput("12.9")).toBe(12);
    expect(parseBudgetInput("500", 200)).toBe(200);
    // A usize::MAX sentinel arrives as an unsafe float; treat it as unlimited.
    expect(parseBudgetInput("18446744073709552000")).toBe(0);
    expect(parseBudgetInput("NaN")).toBe(0);
  });

  it("formats compact token counts cleanly", () => {
    expect(formatCompactCount(450)).toBe("450");
    expect(formatCompactCount(18420)).toBe("18.4k");
    expect(formatCompactCount(200000)).toBe("200k");
    expect(formatCompactCount(1500000)).toBe("1.5M");
  });

  it("computes budget warning and danger thresholds", () => {
    expect(budgetTone(10, 0)).toBe("normal");
    expect(budgetTone(7, 40)).toBe("normal");
    expect(budgetTone(32, 40)).toBe("warn");
    expect(budgetTone(39, 40)).toBe("danger");
  });

  it("extracts valid http/https target URLs from composer text", () => {
    expect(extractTargetUrl("")).toBeNull();
    expect(extractTargetUrl("Summarize active scope")).toBeNull();
    expect(extractTargetUrl("https://portal.acme-lab.example")).toBe("https://portal.acme-lab.example/");
    expect(extractTargetUrl("Review https://api.acme-lab.example/v2/invoices.")).toBe(
      "https://api.acme-lab.example/v2/invoices",
    );
  });

  it("auto-hides Inspector on empty sessions unless manually overridden", () => {
    expect(shouldShowInspector({ railOpen: true, hasActivity: false, manualOverride: null })).toBe(false);
    expect(shouldShowInspector({ railOpen: true, hasActivity: true, manualOverride: null })).toBe(true);
    expect(shouldShowInspector({ railOpen: false, hasActivity: true, manualOverride: null })).toBe(false);
    expect(shouldShowInspector({ railOpen: true, hasActivity: false, manualOverride: true })).toBe(true);
    expect(shouldShowInspector({ railOpen: true, hasActivity: true, manualOverride: false })).toBe(false);
  });
});
