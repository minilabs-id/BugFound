import { create } from "zustand";

export type ViewMode = "normal" | "verbose";

interface UiStore {
  /** Right rail is visible by default and toggled explicitly, never by data. */
  railOpen: boolean;
  sidebarOpen: boolean;
  shortcutsOpen: boolean;
  paletteOpen: boolean;
  viewMode: ViewMode;
  toggleRail: () => void;
  setRailOpen: (open: boolean) => void;
  toggleSidebar: () => void;
  setShortcutsOpen: (open: boolean) => void;
  setPaletteOpen: (open: boolean) => void;
  toggleViewMode: () => void;
}

function storedFlag(key: string, fallback: boolean): boolean {
  const value = localStorage.getItem(key);
  return value === null ? fallback : value === "true";
}

function storeFlag(key: string, value: boolean): void {
  localStorage.setItem(key, String(value));
}

export const useUiStore = create<UiStore>((set) => ({
  railOpen: storedFlag("bugfound.railOpen", true),
  sidebarOpen: storedFlag("bugfound.sidebarOpen", true),
  shortcutsOpen: false,
  paletteOpen: false,
  viewMode: localStorage.getItem("bugfound.viewMode") === "verbose" ? "verbose" : "normal",
  toggleRail: () =>
    set((state) => {
      const railOpen = !state.railOpen;
      storeFlag("bugfound.railOpen", railOpen);
      return { railOpen };
    }),
  setRailOpen: (railOpen) =>
    set(() => {
      storeFlag("bugfound.railOpen", railOpen);
      return { railOpen };
    }),
  toggleSidebar: () =>
    set((state) => {
      const sidebarOpen = !state.sidebarOpen;
      storeFlag("bugfound.sidebarOpen", sidebarOpen);
      return { sidebarOpen };
    }),
  setShortcutsOpen: (shortcutsOpen) => set({ shortcutsOpen }),
  setPaletteOpen: (paletteOpen) => set({ paletteOpen }),
  toggleViewMode: () =>
    set((state) => {
      const viewMode: ViewMode = state.viewMode === "normal" ? "verbose" : "normal";
      localStorage.setItem("bugfound.viewMode", viewMode);
      return { viewMode };
    }),
}));
