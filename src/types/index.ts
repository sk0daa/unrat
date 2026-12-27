export type SeverityName = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | "UNKNOWN";
export type Confidence = "HIGH" | "MEDIUM" | "LOW";
export type Priority = "urgent" | "high" | "moderate" | "low" | "unchecked";

export type Language = "java" | "android" | "dotnet" | "native" | "il2cpp";

export interface ClassRow {
  id: string;
  archive: string;
  name: string;
  kind: "class" | "interface" | "enum" | "annotation" | "record";
  access: string;
  methods: number;
  fields: number;
  status: "ok" | "partial" | "failed";
  severity?: SeverityName;
  findings: number;
  entrypoint: boolean;
  mixin: boolean;
  /** Left out for Java. */
  language?: Language;
}

export interface ResourceRow {
  id: string;
  archive: string;
  path: string;
  size: number;
  compressed: number;
  kind: string;
  extension: string;
  mismatch: boolean;
  entropy: number;
}

export interface NestedArchive {
  id: string;
  depth: number;
  size: number;
  sha256?: string;
  declared: boolean;
  classes: number;
  error?: string;
  kind: "archive" | "dex" | "dotnet" | "native" | "il2cpp" | "asar";
}

export interface Evidence {
  kind: "call" | "string" | "resource" | "structure" | "coverage" | "metadata" | "metric" | "note";
  text: string;
  targetId?: string;
  className?: string;
  method?: string;
  methodDesc?: string;
  offset?: number;
  line?: number;
}

export interface Finding {
  id: string;
  rule: string;
  title: string;
  category: string;
  severity: SeverityName;
  confidence: Confidence;
  classId?: string;
  className?: string;
  method?: string;
  methodDesc?: string;
  line?: number;
  evidence: Evidence[];
  explanation: string;
  legitimate: string;
  action: string;
  context: string[];
  related: string[];
}

export interface Mod {
  loader: string;
  file: string;
  id?: string;
  name?: string;
  version?: string;
  description?: string;
  license?: string;
  minecraft?: string;
  environment?: string;
  authors: string[];
  dependencies: { id: string; range?: string; kind: string }[];
  nested: string[];
}

export interface Metadata {
  loaders: string[];
  mods: Mod[];
  manifest: Record<string, string>;
  entrypoints: { source: string; key: string; className: string; member?: string; classId?: string }[];
  mixins: { file: string; pkg?: string; plugin?: string; client: string[]; common: string[]; server: string[]; required: boolean }[];
  access: { file: string; type: string; entries: number; sample: string[] }[];
  warnings: string[];
}

export interface Counts {
  classes: number;
  parsed: number;
  partial: number;
  failed: number;
  resources: number;
  nested: number;
  methods: number;
  instructions: number;
}

export interface Brief {
  session: string;
  fileName: string;
  sha256: string;
  size: number;
  engine: string;
  durationMs: number;
  complete: boolean;
  cancelled: boolean;
  priority: Priority;
  metadata: Metadata;
  severities: Record<SeverityName, number>;
  counts: Counts;
  topFindings: { title: string; severity: SeverityName; confidence: Confidence }[];
}

export interface FileSignature {
  state: "valid" | "broken" | "missing" | "unchecked";
  signer?: string;
  issuer?: string;
  fingerprint?: string;
  debug?: boolean;
  selfMade?: boolean;
  detail: string;
}

export interface AndroidApp {
  archive: string;
  packageName?: string;
  label?: string;
  version?: string;
  minSdk?: number;
  targetSdk?: number;
  split?: string;
  application?: string;
  permissions: { name: string; title: string; level: "sensitive" | "notable" | "ordinary" | "other" }[];
  components: { type: string; name: string; exported: boolean; enabled: boolean; permission?: string; actions: string[]; starts?: string }[];
  features: string[];
  meta: Record<string, string>;
  signature?: FileSignature;
}

export interface Program {
  id: string;
  format: "windows" | "elf";
  type: string;
  architecture: string;
  size: number;
  component?: string;
  version: Record<string, string>;
  signature?: FileSignature;
  libraries: { name: string; functions: number; names: string[] }[];
  imports: number;
  exports: number;
  exported: string[];
  sections: { name: string; size: number; entropy: number; executable: boolean }[];
  attached: number;
  built: string[];
  packed?: string;
  administrator: boolean;
  early: boolean;
  runtime?: string;
  references: string[];
  notes: string[];
}

export interface Game {
  engine?: string;
  version?: string;
  backend?: string;
  classes: number;
  functions: number;
  texts: number;
  libraryTypes: number;
  assemblies: string[];
  headset: string[];
  loaders: string[];
  notes: string[];
}

export interface Summary extends Brief {
  path: string;
  classes: ClassRow[];
  resources: ResourceRow[];
  nested: NestedArchive[];
  nestedMetadata: Record<string, Metadata>;
  findings: Finding[];
  failures: { id: string; stage: string; reason: string; limit: boolean }[];
  anomalies: { kind: string; entry?: string; detail: string }[];
  observed: { api: Record<string, number>; classVersions: Record<string, number> };
  apps: AndroidApp[];
  programs: Program[];
  game?: Game | null;
}

export interface ClassDetail {
  id: string;
  archive: string;
  name: string;
  kind: string;
  language: Language;
  major: number;
  access: string;
  superName?: string;
  interfaces: string[];
  sourceFile?: string;
  size: number;
  sha256: string;
  status: "ok" | "partial" | "failed";
  error?: string;
  annotations: string[];
  fields: { name: string; desc: string; access: string }[];
  methods: { name: string; desc: string; access: string; instructions: number }[];
  references: { name: string; id?: string }[];
  referencedBy: { name: string; id?: string }[];
}

/** start, length, type, declaration flag, owner, name, descriptor */
export type Token = [number, number, "c" | "m" | "f", 0 | 1, string, string | null, string | null];

export interface Source {
  unit: string;
  text?: string;
  error?: string;
  /** Pairs of original debug line and reconstructed line. */
  lines?: number[];
  tokens: Token[];
}

export interface Bytecode {
  text: string;
  /** method, descriptor, offset (-1 for the declaration), line */
  anchors: [string, string, number, number][];
}

export type ResourceView =
  | { mode: "text"; id: string; kind: string; size: number; text: string; truncated: boolean }
  | { mode: "image"; id: string; kind: string; size: number; data: string; width: number; height: number }
  | { mode: "hex"; id: string; kind: string; size: number; data: string; offset: number; page: number };

export interface StringPlace {
  classId?: string;
  className?: string;
  method?: string;
  desc?: string;
  offset?: number;
  line?: number;
  resource?: string;
}

export interface StringItem {
  value: string;
  length: number;
  redacted: boolean;
  category: string;
  count: number;
  places: StringPlace[];
  findings: string[];
}

export interface Hit {
  type: string;
  label: string;
  classId?: string;
  className?: string;
  member?: string;
  desc?: string;
  offset?: number;
  resource?: string;
}

export interface GraphNode {
  id: string;
  type: "package" | "class" | "method" | "api" | "entrypoint" | "missing" | "library" | "resource" | "archive";
  label: string;
  detail?: string;
  ref?: string;
  member?: string;
  severity?: SeverityName;
  weight: number;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  kind: "call" | "reference" | "extends" | "implements" | "entrypoint" | "contains" | "resource";
  count: number;
}

export interface GraphData {
  mode: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  hidden: number;
}

export interface ProjectMatch {
  folder: string;
  files: number;
  truncated: boolean;
  matched: { classId: string; name: string; path: string }[];
  missing: { classId: string; name: string }[];
}

export type GraphMode = "packages" | "classes" | "methods" | "entrypoints" | "findings" | "neighbourhood";

export interface ClassDiff {
  name: string;
  status: "added" | "removed" | "modified" | "rebuilt";
  subjectId?: string;
  referenceId?: string;
  subjectSize: number;
  referenceSize: number;
  addedMethods: string[];
  removedMethods: string[];
}

export interface Comparison {
  subjectSha: string;
  referenceSha: string;
  identicalFiles: boolean;
  classCounts: Record<string, number>;
  resourceCounts: Record<string, number>;
  classes: ClassDiff[];
  resources: { path: string; status: string; subjectId?: string; referenceId?: string; subjectSize: number; referenceSize: number }[];
  metadata: { field: string; subject?: string; reference?: string }[];
  newFindings: Finding[];
  notes: string[];
  trustBasis: string;
}

export type ReviewState = "unreviewed" | "investigating" | "explained" | "confirmed" | "false_positive";

export interface Annotations {
  reviews: { finding: string; state: ReviewState; note: string; updated: string }[];
  bookmarks: { id: number; target: string; member?: string | null; label: string; created: string }[];
  notes: { target: string; body: string; updated: string }[];
}

export interface HistoryItem {
  sha256: string;
  fileName: string;
  path: string;
  size: number;
  firstOpened: string;
  lastOpened: string;
  priority: Priority;
  complete: boolean;
  overview: { mod?: string; version?: string; loaders?: string[]; severities?: Partial<Record<SeverityName, number>> };
  reviewed: number;
}

export interface QuarantineItem {
  id: string;
  sha256: string;
  originalPath: string;
  size: number;
  created: string;
  status: "held" | "restored";
  reason: string;
}

export interface Operation {
  id: string;
  kind: "quarantine" | "restore" | "replace" | "rollback";
  sha256: string;
  created: string;
  status: string;
  details: { path?: string; replacement?: string; basis?: string; publisherHashVerified?: boolean };
}

export interface RecoveryState {
  items: QuarantineItem[];
  operations: Operation[];
}

export interface ScannedFile {
  path: string;
  name: string;
  size: number;
  sha256?: string;
  sameContent: string[];
  sameMod: string[];
  previouslyQuarantined: boolean;
  result?: Brief;
  error?: string;
}

export interface AppError {
  code: string;
  message: string;
}
