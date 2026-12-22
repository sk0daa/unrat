import { create } from "zustand";
import { api } from "@/services/api";

export interface Layout {
  sidebar: boolean;
  sidebarWidth: number;
  inspector: boolean;
  inspectorWidth: number;
  bottom: boolean;
  bottomHeight: number;
}

export interface Limits {
  archiveMb: number;
  quotaMb: number;
  analysisSeconds: number;
  heapMb: number;
  entryMb: number;
  expandedMb: number;
  nesting: number;
  decompileSeconds: number;
}

export interface Settings {
  accent: string;
  fontSize: number;
  minimap: boolean;
  motion: "system" | "reduced" | "full";
  revealSensitive: boolean;
  layout: Layout;
  limits: Partial<Limits>;
}

export const DEFAULT_LAYOUT: Layout = {
  sidebar: true, sidebarWidth: 260, inspector: true, inspectorWidth: 300, bottom: true, bottomHeight: 220,
};

export const DEFAULTS: Settings = {
  accent: "#D5D5DD", fontSize: 13, minimap: true, motion: "system", revealSensitive: false, layout: DEFAULT_LAYOUT, limits: {},
};

const clamp = (n: number, min: number, max: number) => Math.min(max, Math.max(min, n));

export function sanitize(raw: Record<string, unknown>): Settings {
  const s = { ...DEFAULTS, ...raw } as Settings;
  const l = { ...DEFAULT_LAYOUT, ...(typeof raw.layout === "object" ? raw.layout : {}) } as Layout;
  return {
    accent: /^#[0-9a-f]{6}$/i.test(String(s.accent)) ? s.accent : DEFAULTS.accent,
    fontSize: clamp(Number(s.fontSize) || DEFAULTS.fontSize, 10, 22),
    minimap: s.minimap !== false,
    motion: ["system", "reduced", "full"].includes(s.motion) ? s.motion : "system",
    revealSensitive: s.revealSensitive === true,
    layout: {
      sidebar: l.sidebar !== false,
      inspector: l.inspector !== false,
      bottom: l.bottom !== false,
      sidebarWidth: clamp(Number(l.sidebarWidth) || 260, 180, 560),
      inspectorWidth: clamp(Number(l.inspectorWidth) || 300, 220, 560),
      bottomHeight: clamp(Number(l.bottomHeight) || 220, 100, 700),
    },
    limits: typeof s.limits === "object" && s.limits ? s.limits : {},
  };
}

interface State extends Settings {
  loaded: boolean;
  past: Layout[];
  resizing: boolean;
  setResizing(resizing: boolean): void;
  load(): Promise<void>;
  update(patch: Partial<Settings>): void;
  /** Applies a layout change and remembers the previous one so it can be undone. */
  setLayout(patch: Partial<Layout>, remember?: boolean): void;
  undoLayout(): void;
}

let timer: ReturnType<typeof setTimeout> | undefined;

function save() {
  clearTimeout(timer);
  timer = setTimeout(() => {
    const { accent, fontSize, minimap, motion, revealSensitive, layout, limits } = useSettings.getState();
    void api.saveSettings({ accent, fontSize, minimap, motion, revealSensitive, layout, limits }).catch(() => undefined);
  }, 300);
}

export const useSettings = create<State>((set, get) => ({
  ...DEFAULTS,
  loaded: false,
  past: [],
  resizing: false,
  setResizing: (resizing) => set({ resizing }),
  async load() {
    try {
      set({ ...sanitize((await api.settings()) ?? {}), loaded: true });
    } catch {
      set({ loaded: true });
    }
  },
  update(patch) {
    set(sanitize({ ...get(), ...patch } as unknown as Record<string, unknown>));
    save();
  },
  setLayout(patch, remember = true) {
    const { layout, past } = get();
    set({ layout: { ...layout, ...patch }, past: remember ? [...past.slice(-29), layout] : past });
    save();
  },
  undoLayout() {
    const { past } = get();
    const previous = past.at(-1);
    if (!previous) return;
    set({ layout: previous, past: past.slice(0, -1) });
    save();
  },
}));
