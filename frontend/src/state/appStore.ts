import { create } from "zustand";
import { appReady } from "../lib/ipc";
import type { AppSnapshot } from "../lib/types";

type Connection = "connecting" | "connected" | "error";
export type Theme = "dark" | "light" | "system";

interface AppStore {
  connection: Connection;
  snapshot: AppSnapshot | null;
  error: string | null;
  theme: Theme;
  initialize: () => Promise<void>;
  setTheme: (theme: Theme) => void;
}

const THEME_KEY = "bugfound.theme";

function storedTheme(): Theme {
  const value = localStorage.getItem(THEME_KEY);
  return value === "light" || value === "dark" || value === "system" ? value : "system";
}

export const useAppStore = create<AppStore>((set) => ({
  connection: "connecting",
  snapshot: null,
  error: null,
  theme: storedTheme(),
  initialize: async () => {
    // A retry after a failed first connect is the only way back into the app,
    // so a new attempt must show progress instead of a stale error screen.
    set((state) =>
      state.connection === "connected" ? state : { ...state, connection: "connecting", error: null },
    );
    try {
      const snapshot = await appReady();
      set({ snapshot, connection: "connected", error: null });
    } catch (error) {
      set({
        connection: "error",
        error: error instanceof Error ? error.message : String(error),
      });
    }
  },
  setTheme: (theme) => {
    localStorage.setItem(THEME_KEY, theme);
    set({ theme });
  },
}));

/**
 * Write the resolved palette to the root element. An explicit choice is written
 * as a data attribute (and the pre-paint script in index.html already did it on
 * boot); "system" clears the attribute so the CSS media query owns the palette.
 */
export function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  if (theme === "system") {
    delete root.dataset.theme;
    return;
  }
  root.dataset.theme = theme;
}
