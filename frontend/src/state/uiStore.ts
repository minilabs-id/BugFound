import { create } from "zustand";

interface UiStore {
  sidebarOpen: boolean;
  toggleSidebar: () => void;
  setSidebarOpen: (open: boolean) => void;
}

function isNarrowViewport(): boolean {
  return typeof window !== "undefined" && window.innerWidth <= 760;
}

function storedSidebarOpen(): boolean {
  const value = localStorage.getItem("bugfound.sidebarOpen");
  return value === null ? !isNarrowViewport() : value === "true";
}

export const useUiStore = create<UiStore>((set) => ({
  sidebarOpen: storedSidebarOpen(),
  toggleSidebar: () =>
    set((state) => {
      const sidebarOpen = !state.sidebarOpen;
      localStorage.setItem("bugfound.sidebarOpen", String(sidebarOpen));
      return { sidebarOpen };
    }),
  setSidebarOpen: (sidebarOpen) => {
    localStorage.setItem("bugfound.sidebarOpen", String(sidebarOpen));
    set({ sidebarOpen });
  },
}));
