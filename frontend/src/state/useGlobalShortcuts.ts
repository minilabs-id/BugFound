import { useEffect, useRef } from "react";

interface ShortcutActions {
  newSession: () => void;
  toggleSidebar: () => void;
  toggleDrawer: () => void;
}

/** Global Ctrl/Cmd shortcuts. Actions are read through a ref so the listener
 *  installs once instead of rebinding on every App render. */
export function useGlobalShortcuts(
  actions: ShortcutActions,
  openSettings: (tab?: "general" | "shortcuts") => void,
) {
  const actionsRef = useRef(actions);
  actionsRef.current = actions;
  const openSettingsRef = useRef(openSettings);
  openSettingsRef.current = openSettings;

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const mod = event.ctrlKey || event.metaKey;
      const key = event.key.toLowerCase();
      if (mod && key === "n") {
        event.preventDefault();
        actionsRef.current.newSession();
      }
      if (mod && event.key === "/") {
        event.preventDefault();
        openSettingsRef.current("shortcuts");
      }
      if (mod && event.key === ",") {
        event.preventDefault();
        openSettingsRef.current("general");
      }
      if (mod && key === "b") {
        event.preventDefault();
        actionsRef.current.toggleSidebar();
      }
      if (mod && key === "j") {
        event.preventDefault();
        actionsRef.current.toggleDrawer();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}
