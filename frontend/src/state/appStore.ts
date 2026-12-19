import { create } from "zustand";
import { appReady } from "../lib/ipc";
import type { AppSnapshot } from "../lib/types";

type Connection = "connecting" | "connected" | "error";

interface AppStore {
  connection: Connection;
  snapshot: AppSnapshot | null;
  error: string | null;
  initialize: () => Promise<void>;
}

export const useAppStore = create<AppStore>((set) => ({
  connection: "connecting",
  snapshot: null,
  error: null,
  initialize: async () => {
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
}));
