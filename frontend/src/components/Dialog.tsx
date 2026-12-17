import { useEffect, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";

interface Props {
  /** Accessible label for the dialog, read by screen readers. */
  title: string;
  children: ReactNode;
  onClose: () => void;
  /** Set initial focus to the first focusable element (default true). */
  initialFocus?: boolean;
  className?: string;
}

const FOCUSABLE =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function focusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
    (el) => !el.hasAttribute("hidden") && el.offsetParent !== null,
  );
}

/**
 * Accessible modal dialog wrapper (WAI-ARIA APG "Dialog (Modal)" pattern):
 * focus moves into the dialog on open, Tab/Shift+Tab are trapped inside,
 * Escape closes, and focus returns to the element that opened it on close.
 * Background content is marked inert so screen readers can't escape it.
 */
export function Dialog({ title, children, onClose, initialFocus = true, className = "" }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);
  const capturedReturnFocusRef = useRef(false);
  // StrictMode mounts, cleans up, and mounts the same component again. A
  // per-mount token lets the stale cleanup skip both focus restoration and the
  // opener capture so the second mount keeps focus inside the dialog.
  const mountTokenRef = useRef(0);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const node = ref.current;
    if (!node) return;
    const token = ++mountTokenRef.current;
    if (!capturedReturnFocusRef.current) {
      capturedReturnFocusRef.current = true;
      returnFocusRef.current = document.activeElement as HTMLElement | null;
    }

    // Make everything outside this dialog inert. The dialog lives in a portal
    // directly under <body>, so marking the app root inert isolates the modal
    // without making the dialog itself inert.
    document.querySelectorAll<HTMLElement>("body > *").forEach((el) => {
      if (el.contains(node)) return;
      el.setAttribute("inert", "");
      el.setAttribute("data-dialog-inert", "1");
    });

    // Move initial focus once when the dialog opens.
    if (initialFocus) {
      const targets = focusableElements(node);
      (targets[0] ?? node).focus();
    }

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
        // A stale StrictMode cleanup must not undo the remounted dialog's
        // inert background or steal focus from it.
        if (mountTokenRef.current !== token) return;
        // Un-inert everything we previously marked.
        document.querySelectorAll<HTMLElement>("[data-dialog-inert]").forEach((el) => {
          el.removeAttribute("data-dialog-inert");
          el.removeAttribute("inert");
        });
        returnFocusRef.current?.focus?.();
      });
    };
  }, [initialFocus]);

  return createPortal(
    <div className="dialog-backdrop" role="presentation" onClick={onClose}>
      <section
        ref={ref}
        className={`settings-dialog ${className}`}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onClick={(event) => event.stopPropagation()}
      >
        {children}
      </section>
    </div>,
    document.body,
  );
}
