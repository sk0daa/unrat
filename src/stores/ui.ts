import type { ReactNode } from "react";
import { create } from "zustand";
import { errorOf } from "@/lib/format";
import { api } from "@/services/api";
import type { Hit } from "@/types";

export type View =
  | "home" | "explorer" | "analysis" | "graph" | "strings" | "resources" | "compare" | "recovery" | "reports" | "history" | "settings";
export type BottomTab = "findings" | "log" | "references" | "search" | "errors" | "warnings";

export interface Job {
  id: number;
  title: string;
  stage: string;
  done: number;
  total: number;
  cancelling: boolean;
}

export interface LogLine {
  id: number;
  time: Date;
  level: "info" | "warning" | "error";
  message: string;
}

export interface MenuItem {
  label: string;
  hint?: string;
  icon?: ReactNode;
  danger?: boolean;
  disabled?: boolean;
  separated?: boolean;
  run(): void;
}

export interface Dialog {
  title: string;
  body?: ReactNode;
  confirm: string;
  danger?: boolean;
  /** Shows a text field and resolves with its content. */
  input?: { label: string; value: string; multiline?: boolean; required?: boolean };
  /** Shows a checkbox that must be ticked first. */
  acknowledge?: string;
  /** Shows a ticked checkbox and resolves with "on" or "off". */
  option?: string;
  resolve(value: string | null): void;
}

export interface SearchResults {
  query: string;
  running: boolean;
  hits: Hit[];
  truncated: boolean;
  source: { classId: string; line: number; column: number; text: string }[];
  searched: number;
}

interface State {
  view: View;
  bottomTab: BottomTab;
  palette: "commands" | "search" | null;
  menu: { x: number; y: number; items: MenuItem[] } | null;
  dialog: Dialog | null;
  toasts: { id: number; level: LogLine["level"]; message: string; action?: { label: string; run(): void } }[];
  logs: LogLine[];
  jobs: Job[];
  references: { title: string; items: Hit[]; truncated: boolean; running: boolean } | null;
  search: SearchResults | null;
  dropping: boolean;
  set(patch: Partial<State>): void;
  log(level: LogLine["level"], message: string): void;
  toast(message: string, level?: LogLine["level"], action?: { label: string; run(): void }): void;
  dismiss(id: number): void;
  /** Reports a failure in the log and as a notification. */
  fail(what: string, e: unknown): void;
  ask(dialog: Omit<Dialog, "resolve">): Promise<string | null>;
  /** Runs cancellable backend work and tracks its real progress. */
  job<T>(title: string, work: (id: number) => Promise<T>): Promise<T>;
  cancel(id: number): void;
}

let serial = 0;

export const useUi = create<State>((set, get) => ({
  view: "home",
  bottomTab: "findings",
  palette: null,
  menu: null,
  dialog: null,
  toasts: [],
  logs: [],
  jobs: [],
  references: null,
  search: null,
  dropping: false,
  set: (patch) => set(patch),
  log: (level, message) => set((s) => ({ logs: [...s.logs.slice(-1999), { id: ++serial, time: new Date(), level, message }] })),
  toast(message, level = "info", action) {
    const id = ++serial;
    set((s) => ({ toasts: [...s.toasts.slice(-3), { id, level, message, action }] }));
    setTimeout(() => get().dismiss(id), level === "error" ? 9000 : 4500);
  },
  dismiss: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
  fail(what, e) {
    const { code, message } = errorOf(e);
    if (code === "cancelled") {
      get().log("info", `${what}: cancelled.`);
      return;
    }
    get().log("error", `${what}: ${message}`);
    get().toast(`${what}. ${message}`, "error");
  },
  ask: (dialog) =>
    new Promise((resolve) => {
      get().dialog?.resolve(null);
      set({ dialog: { ...dialog, resolve: (value) => (set({ dialog: null }), resolve(value)) } });
    }),
  async job(title, work) {
    const id = await api.begin();
    set((s) => ({ jobs: [...s.jobs, { id, title, stage: "", done: 0, total: 0, cancelling: false }] }));
    try {
      return await work(id);
    } finally {
      set((s) => ({ jobs: s.jobs.filter((j) => j.id !== id) }));
    }
  },
  cancel(id) {
    set((s) => ({ jobs: s.jobs.map((j) => (j.id === id ? { ...j, cancelling: true } : j)) }));
    void api.cancel(id);
  },
}));
