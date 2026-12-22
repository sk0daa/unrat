import { api } from "@/services/api";
import type { Bytecode, ClassDetail, Source } from "@/types";

/** Bounded promise cache. The backend keeps recovered source on disk, so this only avoids round trips. */
function cached<T>(size: number, load: (session: string, id: string) => Promise<T>) {
  const map = new Map<string, Promise<T>>();
  return (session: string, id: string): Promise<T> => {
    const key = `${session}\n${id}`;
    let value = map.get(key);
    if (value) map.delete(key);
    else {
      value = load(session, id);
      value.catch(() => map.delete(key));
    }
    map.set(key, value);
    if (map.size > size) map.delete(map.keys().next().value!);
    return value;
  };
}

export const loadSource = cached<Source>(60, api.source);
export const loadBytecode = cached<Bytecode>(40, api.bytecode);
export const loadClass = cached<ClassDetail>(300, api.classDetail);
