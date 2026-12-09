import { useCallback, useEffect, useId, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Icon } from "./Icon";

interface Props {
  title: string;
  icon?: ReactNode;
  onClose: () => void;
  /** Extra class for the dialog surface (width presets). */
  className?: string;
  /** Optional footer row, rendered after the scrollable body. */
  actions?: ReactNode;
  children: ReactNode;
}

const FOCUSABLE =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * One modal surface for every dialog in the app.
 *
 * Owns the parts each dialog kept getting wrong on its own: Escape closes,
 * Tab cycles inside the dialog, focus moves to the first control on open, and
 * focus returns to whatever opened it on close. The backdrop is a sibling, not
 * a parent, so a stray click cannot close the dialog by bubbling through the
 * panel.
 */
export function Dialog({ title, icon, onClose, className, actions, children }: Props) {
  const surfaceRef = useRef<HTMLElement>(null);
  const restoreRef = useRef<Element | null>(null);
  const titleId = useId();
  // Kept in a ref so the mount effect never re-runs on a parent re-render. The
  // status poll re-renders the whole app every 1.5s; depending on `onClose`
  // here would steal focus from whatever the operator is typing into.
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {    restoreRef.current = document.activeElement;
    const surface = surfaceRef.current;
    // Focus the panel itself first: a screen reader then announces the dialog
    // title before anything else, and Tab moves to the first control inside.
    surface?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeRef.current();
        return;
      }
      if (event.key !== "Tab" || !surface) return;
      const items = Array.from(surface.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
        (item) => item.offsetParent !== null || item === document.activeElement,
      );
      if (!items.length) {
        event.preventDefault();
        surface.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      const active = document.activeElement;
      if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      } else if (event.shiftKey && (active === first || active === surface)) {
        event.preventDefault();
        last.focus();
      }
    };

    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("keydown", onKeyDown, true);
      const restore = restoreRef.current;
      if (restore instanceof HTMLElement && document.contains(restore)) restore.focus();
    };
  }, []);

  return createPortal(
    <>
      <div className="dialog-backdrop" aria-hidden="true" onClick={onClose} />
      <section
        className={`settings-dialog${className ? ` ${className}` : ""}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        ref={surfaceRef}
      >
        <div className="dialog-header">
          <div className="dialog-title">
            {icon}
            <h2 id={titleId}>{title}</h2>
          </div>
          <button type="button" className="icon-button ghost" aria-label="Close dialog" onClick={onClose}>
            <Icon name="close" size={16} />
          </button>
        </div>
        <div className="dialog-body">{children}</div>
        {actions && <div className="dialog-actions">{actions}</div>}
      </section>
    </>,
    document.body,
  );
}

interface ConfirmProps {
  title: string;
  message: string;
  confirmLabel: string;
  tone?: "primary" | "danger";
  onConfirm: () => void;
  onCancel: () => void;
}

/** Two-button decision. Used anywhere an action cannot be taken back. */
export function ConfirmDialog({
  title,
  message,
  confirmLabel,
  tone = "primary",
  onConfirm,
  onCancel,
}: ConfirmProps) {
  const cancel = useCallback(() => onCancel(), [onCancel]);
  return (
    <Dialog
      title={title}
      className="confirm-dialog"
      onClose={cancel}
      actions={
        <>
          <button type="button" className="button" onClick={cancel}>
            Cancel
          </button>
          <button
            type="button"
            className={`button ${tone === "danger" ? "danger" : "primary"}`}
            onClick={onConfirm}
          >
            {confirmLabel}
          </button>
        </>
      }
    >
      <p className="dialog-message">{message}</p>
    </Dialog>
  );
}
