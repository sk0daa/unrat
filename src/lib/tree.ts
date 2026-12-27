import { simpleName } from "@/lib/format";
import type { ClassRow, ResourceRow, SeverityName, Summary } from "@/types";
import { SEVERITIES } from "@/lib/format";

export interface TreeNode {
  id: string;
  type: "archive" | "folder" | "class" | "resource";
  label: string;
  /** Path below the archive for folders, entry id for files. */
  ref: string;
  children: TreeNode[];
  classRow?: ClassRow;
  resource?: ResourceRow;
  severity?: SeverityName;
}

export interface TreeRow {
  node: TreeNode;
  depth: number;
  open: boolean;
}

export type TreeFilter = "all" | "findings" | "entrypoints" | "mixins" | "nested" | "resources";

const worse = (a?: SeverityName, b?: SeverityName) => (!a ? b : !b ? a : SEVERITIES.indexOf(a) <= SEVERITIES.indexOf(b) ? a : b);

function accepts(filter: TreeFilter, c: ClassRow | null, archive: string): boolean {
  switch (filter) {
    case "all": return true;
    case "findings": return !!c && c.findings > 0;
    case "entrypoints": return !!c && c.entrypoint;
    case "mixins": return !!c && c.mixin;
    case "nested": return archive !== "";
    case "resources": return !c;
  }
}

/** Builds the archive tree. Single-child package chains collapse into one row, as IDEs do. */
export function buildTree(inv: Summary, filter: TreeFilter, text: string, matches?: Set<string>): TreeNode {
  const root: TreeNode = { id: "", type: "archive", label: inv.fileName, ref: "", children: [] };
  const folders = new Map<string, TreeNode>([["", root]]);
  const needle = text.trim().toLowerCase().replaceAll(".", "/");

  const folder = (key: string): TreeNode => {
    const known = folders.get(key);
    if (known) return known;
    const nestedRoot = key.endsWith("!");
    const cut = key.lastIndexOf("/");
    const node: TreeNode = {
      id: `d:${key}`, type: nestedRoot ? "archive" : "folder", ref: key, children: [],
      label: nestedRoot ? key.slice(cut + 1, -1) : key.slice(cut + 1),
    };
    folders.set(key, node);
    folder(cut < 0 ? "" : key.slice(0, cut)).children.push(node);
    return node;
  };
  const parentOf = (id: string) => folder(id.includes("/") ? id.slice(0, id.lastIndexOf("/")) : "");

  const kept = inv.classes.filter((c) =>
    accepts(filter, c, c.archive) && (matches ? matches.has(c.id) : !needle || c.name.toLowerCase().includes(needle)));
  const nodes = new Map<string, TreeNode>();
  for (const c of kept) {
    nodes.set(c.id, { id: `c:${c.id}`, type: "class", label: simpleName(c.name), ref: c.id, children: [], classRow: c, severity: c.severity });
  }
  for (const c of kept) {
    const node = nodes.get(c.id)!;
    const dollar = c.id.lastIndexOf("$");
    const outer = dollar > c.id.lastIndexOf("/") ? nodes.get(`${c.id.slice(0, dollar)}.class`) : undefined;
    if (outer) {
      node.label = c.id.slice(dollar + 1, -".class".length);
      outer.children.push(node);
    } else parentOf(c.id).children.push(node);
  }
  if (!matches) {
    const nestedIds = new Set(inv.nested.filter((n) => !n.error).map((n) => n.id));
    const coded = new Set(inv.nested.filter((n) => n.kind !== "archive").map((n) => n.id));
    for (const r of inv.resources) {
      if (!accepts(filter, null, r.archive) || (needle && !r.path.toLowerCase().includes(needle)) || nestedIds.has(r.id)) {
        // Programs and app code show up as folders of their classes. Their bytes stay reachable below.
        if (coded.has(r.id) && accepts(filter, null, r.archive) && !needle) folder(`${r.id}!`).children.push({ id: `r:${r.id}`, type: "resource", label: "File content", ref: r.id, children: [], resource: r });
        continue;
      }
      parentOf(r.id).children.push({ id: `r:${r.id}`, type: "resource", label: simpleName(r.path), ref: r.id, children: [], resource: r });
    }
  }

  const order = { archive: 0, folder: 1, class: 2, resource: 3 };
  /** Returns whether the folder holds classes, which decides between package and path notation. */
  const finish = (n: TreeNode): boolean => {
    const code = n.children.map(finish).some(Boolean) || n.type === "class";
    while (n.type === "folder" && n.children.length === 1 && n.children[0]!.type === "folder") {
      const only = n.children[0]!;
      n.label = `${n.label}${code ? "." : "/"}${only.label}`;
      n.id = only.id;
      n.ref = only.ref;
      n.children = only.children;
    }
    n.children.sort((a, b) => order[a.type] - order[b.type] || a.label.localeCompare(b.label, undefined, { numeric: true }));
    for (const c of n.children) n.severity = worse(n.severity, c.severity);
    return code;
  };
  finish(root);
  // A program that was opened by itself is not inside of anything.
  const only = root.children[0];
  if (root.children.length === 1 && only!.type === "archive" && only!.label === root.label) root.children = only!.children;
  return root;
}

export function flatten(root: TreeNode, open: Set<string>, all = false): TreeRow[] {
  const rows: TreeRow[] = [];
  const visit = (node: TreeNode, depth: number) => {
    const isOpen = node === root || all || open.has(node.id);
    rows.push({ node, depth, open: isOpen });
    if (isOpen) for (const c of node.children) visit(c, depth + 1);
  };
  visit(root, 0);
  return rows;
}

/** Folder ids that must be open for an entry to be visible. */
export function ancestors(root: TreeNode, ref: string): string[] {
  const path: string[] = [];
  const visit = (n: TreeNode): boolean => {
    if (n.type !== "folder" && n.type !== "archive" && n.ref === ref) return true;
    for (const c of n.children) {
      if (visit(c)) {
        path.push(n.id);
        return true;
      }
    }
    return false;
  };
  visit(root);
  return path;
}
