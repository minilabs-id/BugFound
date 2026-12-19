import { useEffect, useRef, type RefObject } from "react";

const FOCUSABLE =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function focusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
    (el) => !el.hasAttribute("hidden") && el.offsetParent !== null,
  );
}

interface Options {
  enabled: boolean;
  containerRef: RefObject<HTMLElement | null>;
  onClose: () => void;
  /** Selector for the element that should receive focus on open. */
  initialFocusSelector?: string;
  /** Sibling elements that stay interactive (for example an overlay backdrop). */
  inertExcludeSelector?: string;
}

/**
 * WAI-ARIA modal focus management for an existing surface: moves focus in,
 * traps Tab/Shift+Tab, closes on Escape, marks sibling content inert, and
 * restores focus to the opener on close. Safe under StrictMode's double mount.
 */
export function useFocusTrap({
  enabled,
  containerRef,
  onClose,
  initialFocusSelector,
  inertExcludeSelector,
}: Options) {
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const returnFocusRef = useRef<HTMLElement | null>(null);
  const capturedReturnFocusRef = useRef(false);
  const mountTokenRef = useRef(0);

  useEffect(() => {
    if (!enabled) return;
    const node = containerRef.current;
    if (!node) return;
    const token = ++mountTokenRef.current;
    if (!capturedReturnFocusRef.current) {
      capturedReturnFocusRef.current = true;
      returnFocusRef.current = document.activeElement as HTMLElement | null;
    }

    const siblings = node.parentElement ? Array.from(node.parentElement.children) : [];
    for (const sibling of siblings) {
      if (sibling === node || sibling.contains(node)) continue;
      if (inertExcludeSelector && sibling.matches(inertExcludeSelector)) continue;
      if (sibling.tagName === "SCRIPT" || sibling.tagName === "STYLE") continue;
      sibling.setAttribute("inert", "");
      sibling.setAttribute("data-focus-inert", "1");
    }

    const initial = initialFocusSelector
      ? node.querySelector<HTMLElement>(initialFocusSelector)
      : null;
    (initial ?? focusableElements(node)[0] ?? node).focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onCloseRef.current();
        return;
      }
      if (event.key !== "Tab") return;
      const targets = focusableElements(node);
      if (targets.length === 0) return;
      const first = targets[0];
      const last = targets[targets.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown, true);

    return () => {
      document.removeEventListener("keydown", onKeyDown, true);
      requestAnimationFrame(() => {
        if (mountTokenRef.current !== token) return;
        document.querySelectorAll<HTMLElement>("[data-focus-inert]").forEach((el) => {
          el.removeAttribute("data-focus-inert");
          el.removeAttribute("inert");
        });
        capturedReturnFocusRef.current = false;
        returnFocusRef.current?.focus?.();
      });
    };
  }, [enabled, containerRef, initialFocusSelector, inertExcludeSelector]);
}
