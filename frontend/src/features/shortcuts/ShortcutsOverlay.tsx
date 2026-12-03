import { Dialog } from "../../components/Dialog";
import { Icon } from "../../components/Icon";

const SHORTCUTS: [string, string][] = [
  ["Ctrl + N", "New session"],
  ["Ctrl + B", "Toggle sidebar"],
  ["Ctrl + /", "Show this help"],
  ["Enter", "Send message / steer a running turn"],
  ["Shift + Enter", "Newline in composer"],
  ["Esc", "Stop the running turn / decline an approval"],
  ["Ctrl + Shift + M", "Focus the model picker"],
  ["Ctrl + J", "Toggle session rail"],
];

export function ShortcutsOverlay({ onClose }: { onClose: () => void }) {
  return (
    <Dialog title="Keyboard shortcuts" onClose={onClose} className="shortcuts-dialog">
      <div className="dialog-header">
        <div className="dialog-title"><Icon name="core" size={17} /><h2>Shortcuts</h2></div>
        <button type="button" className="icon-button ghost" aria-label="Close shortcuts" onClick={onClose}>
          <Icon name="close" size={16} />
        </button>
      </div>
      <div className="shortcut-list">
        {SHORTCUTS.map(([key, label]) => (
          <div className="shortcut-row" key={key}>
            <kbd>{key}</kbd><span>{label}</span>
          </div>
        ))}
      </div>
    </Dialog>
  );
}
