import { create } from "zustand";

export type ViewMode = "normal" | "verbose";

interface UiStore {
  railOpen: boolean;
  sidebarOpen: boolean;
  viewMode: ViewMode;
  toggleRail: () => void;
  toggleSidebar: () => void;
  setRailOpen: (open: boolean) => void;
  setSidebarOpen: (open: boolean) => void;
  setViewMode: (viewMode: ViewMode) => void;
}

function storedFlag(key: string, fallback: boolean): boolean {
  const value = localStorage.getItem(key);
  return value === null ? fallback : value === "true";
}

function isNarrowViewport(): boolean {
  return typeof window !== "undefined" && window.innerWidth <= 760;
}

export const useUiStore = create<UiStore>((set) => ({
  railOpen: false,
  sidebarOpen: isNarrowViewport() ? false : storedFlag("bugfound.sidebarOpen", true),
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
  setRailOpen: (railOpen) => {
    localStorage.setItem("bugfound.railOpen", String(railOpen));
    set({ railOpen });
  },
  setSidebarOpen: (sidebarOpen) => {
    localStorage.setItem("bugfound.sidebarOpen", String(sidebarOpen));
    set({ sidebarOpen });
  },
  setViewMode: (viewMode) => {
    localStorage.setItem("bugfound.viewMode", viewMode);
    set({ viewMode });
  },
}));

