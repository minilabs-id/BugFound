import { create } from "zustand";

export type ViewMode = "normal" | "verbose";

interface UiStore {
  /** Right rail is visible by default and toggled explicitly, never by data. */
  railOpen: boolean;
  sidebarOpen: boolean;
  shortcutsOpen: boolean;
  viewMode: ViewMode;
  toggleRail: () => void;
  toggleSidebar: () => void;
  setShortcutsOpen: (open: boolean) => void;
  toggleViewMode: () => void;
}

function storedFlag(key: string, fallback: boolean): boolean {
  const value = localStorage.getItem(key);
  return value === null ? fallback : value === "true";
}

export const useUiStore = create<UiStore>((set) => ({
  railOpen: storedFlag("bugfound.railOpen", true),
  sidebarOpen: storedFlag("bugfound.sidebarOpen", true),
  shortcutsOpen: false,
  viewMode: localStorage.getItem("bugfound.viewMode") === "verbose" ? "verbose" : "normal",
  toggleRail: () =>
    set((state) => {
      const railOpen = !state.railOpen;
      localStorage.setItem("bugfound.railOpen", String(railOpen));
      return { railOpen };
    }),
  toggleSidebar: () =>
    set((state) => {
      const sidebarOpen = !state.sidebarOpen;
      localStorage.setItem("bugfound.sidebarOpen", String(sidebarOpen));
      return { sidebarOpen };
    }),
  setShortcutsOpen: (shortcutsOpen) => set({ shortcutsOpen }),
  toggleViewMode: () =>
    set((state) => {
      const viewMode: ViewMode = state.viewMode === "normal" ? "verbose" : "normal";
      localStorage.setItem("bugfound.viewMode", viewMode);
      return { viewMode };
    }),
}));
