import { invoke } from "@tauri-apps/api/core";
import type {
  Annotations, Bytecode, ClassDetail, Comparison, GraphData, GraphMode, HistoryItem, Hit, ProjectMatch, RecoveryState, ResourceView,
  ReviewState, ScannedFile, Source, StringItem, Summary,
} from "@/types";

const query = <T>(session: string, method: string, params: object) => invoke<T>("engine_query", { session, method, params });

export interface ReportOptions {
  includePaths: boolean;
  includeNotes: boolean;
  includeInformational: boolean;
  includeComparison: boolean;
  includeRecovery: boolean;
}

export const api = {
  appInfo: () =>
    invoke<{ version: string; engine: string; isolation: { networkBlocked: boolean; filesBlocked: boolean } | null; problem: string | null }>("app_info"),
  begin: () => invoke<number>("begin_request"),
  cancel: (id: number) => invoke<void>("cancel_request", { id }),
  open: (id: number, path: string) => invoke<Summary>("open_archive", { id, path }),
  reopen: (id: number, sha256: string) => invoke<Summary>("reopen", { id, sha256 }),
  close: (session: string) => invoke<void>("close_investigation", { session }),

  classDetail: (s: string, id: string) => query<ClassDetail>(s, "class", { class: id }),
  bytecode: (s: string, id: string) => query<Bytecode>(s, "bytecode", { class: id }),
  resource: (s: string, id: string, offset = 0, hex = false) => query<ResourceView>(s, "resource", { resource: id, offset, hex }),
  strings: (s: string, p: { query: string; category: string; offset: number; limit: number; reveal: boolean }) =>
    query<{ total: number; counts: Record<string, number>; items: StringItem[] }>(s, "strings", p),
  search: (s: string, text: string, limit = 300) => query<{ items: Hit[]; truncated: boolean }>(s, "search", { query: text, limit }),
  references: (s: string, owner: string, name?: string | null, desc?: string | null) =>
    query<{ items: Hit[]; truncated: boolean }>(s, "references", { owner, name: name ?? "", desc: desc ?? "" }),
  graph: (s: string, mode: GraphMode, focus?: string, depth = 1, limit = 150) =>
    query<GraphData>(s, "graph", { mode, focus: focus ?? "", depth, limit }),

  source: (s: string, id: string) => invoke<Source>("get_source", { session: s, class: id }),
  recoverAll: (id: number, session: string) =>
    invoke<{ done: number; failed: number; total: number; cancelled: boolean }>("recover_all_sources", { id, session }),
  searchSource: (session: string, text: string, matchCase: boolean) =>
    invoke<{ items: { classId: string; line: number; column: number; text: string }[]; searched: number }>("search_source", { session, query: text, matchCase }),
  exportSources: (id: number, session: string, classes: string[] | null, target: string, format: "folder" | "zip" | "compact") =>
    invoke<{ path: string; written: number; failed: number; cleaned: number }>("export_sources", { id, session, classes, target, format, authorised: true }),
  matchProject: (session: string, folder: string) => invoke<ProjectMatch>("match_project", { session, folder }),
  projectSource: (session: string, id: string) => invoke<string>("project_source", { session, class: id }),
  compare: (session: string, reference: string, basis: string) => invoke<Comparison>("compare", { session, reference, basis }),

  annotations: (session: string) => invoke<Annotations>("get_annotations", { session }),
  setReview: (session: string, finding: string, review: ReviewState, note: string) =>
    invoke<Annotations>("set_review", { session, finding, review, note }),
  toggleBookmark: (session: string, target: string, label: string, member: string | null = null) =>
    invoke<Annotations>("toggle_bookmark", { session, target, member, label }),
  setNote: (session: string, target: string, body: string) => invoke<Annotations>("set_note", { session, target, body }),

  history: () => invoke<HistoryItem[]>("history"),
  forget: (sha256: string | null) => invoke<void>("forget_history", { sha256 }),
  settings: () => invoke<Record<string, unknown>>("get_settings"),
  saveSettings: (settings: object) => invoke<void>("set_settings", { settings }),
  usage: () => invoke<{ samples: number; sources: number; quarantine: number }>("storage_usage"),
  clearCache: () => invoke<void>("clear_cache"),

  pick: (title: string, folder = false) => invoke<string | null>("pick_path", { title, folder }),
  pickZip: (title: string, name: string) => invoke<string | null>("pick_path", { title, folder: false, save: name }),
  hash: (path: string) => invoke<{ sha256: string; size: number }>("hash_path", { path }),
  defaultMods: () => invoke<string | null>("default_mods_folder"),
  scan: (id: number, folder: string) => invoke<{ files: ScannedFile[]; total: number }>("scan_folder", { id, folder }),
  recovery: () => invoke<RecoveryState>("recovery_state"),
  quarantine: (path: string, sha256: string, reason: string) => invoke<RecoveryState>("quarantine_file", { path, sha256, reason }),
  restore: (id: string) => invoke<RecoveryState>("restore_file", { id }),
  replace: (p: { target: string; targetSha256: string; trusted: string; trustedSha256: string; basis: string; published: string | null }) =>
    invoke<RecoveryState>("replace_file", p),
  rollback: (operation: string) => invoke<RecoveryState>("rollback_replacement", { operation }),
  saveReport: (session: string, format: "html" | "json" | "pdf", options: ReportOptions) =>
    invoke<string | null>("save_report", { session, format, options }),
};
