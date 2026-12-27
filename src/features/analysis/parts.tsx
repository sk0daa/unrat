import type { ReactNode } from "react";
import { dots } from "@/lib/format";
import { useWorkspace } from "@/stores/workspace";

export function Block({ title, children, note }: { title: string; children: ReactNode; note?: string }) {
  return (
    <section className="border-t border-line py-4 first:border-t-0">
      <h3 className="text-sm">{title}</h3>
      {note && <p className="mb-2 mt-0.5 max-w-[75ch] text-xs text-dim">{note}</p>}
      <div className="mt-2">{children}</div>
    </section>
  );
}

export function ClassRef({ name, member, id }: { name: string; member?: string; id?: string }) {
  const open = useWorkspace((s) => s.openClass);
  const text = `${dots(name)}${member ? `.${member}` : ""}`;
  return id ? <button type="button" className="truncate text-left font-mono text-2xs hover:underline underline-offset-2" onClick={() => open(id, member ? { target: { member } } : {})}>{text}</button> : <span className="truncate font-mono text-2xs text-dim" title="Not found in this file">{text}</span>;
}
