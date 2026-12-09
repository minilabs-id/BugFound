import { Dialog } from "../../components/Dialog";
import { Icon } from "../../components/Icon";

const SHORTCUTS: [string, string][] = [
  ["Ctrl + K", "Command palette"],
  ["Ctrl + N", "New session"],
  ["Ctrl + B", "Toggle sidebar"],
  ["Ctrl + J", "Toggle session rail"],
  ["Ctrl + /", "Show this help"],
  ["Ctrl + Shift + M", "Focus the model picker"],
  ["Enter", "Send message / steer a running turn"],
  ["Shift + Enter", "Newline in composer"],
  ["Esc", "Stop the running turn, or close a dialog"],
];

export function ShortcutsOverlay({ onClose }: { onClose: () => void }) {
  return (
    <Dialog
      title="Shortcuts"
      className="shortcuts-dialog"
      icon={<Icon name="core" size={17} />}
      onClose={onClose}
    >
      <div className="shortcut-list">
        {SHORTCUTS.map(([key, label]) => (
          <div className="shortcut-row" key={key}>
            <kbd>{key}</kbd>
            <span>{label}</span>
          </div>
        ))}
      </div>
    </Dialog>
  );
}
