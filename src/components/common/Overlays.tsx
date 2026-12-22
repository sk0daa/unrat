import { AnimatePresence, motion } from "framer-motion";
import { X } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Button, Checkbox, IconButton } from "@/components/common/controls";
import { cx } from "@/lib/cx";
import { type Dialog, useUi } from "@/stores/ui";

const fade = { initial: { opacity: 0 }, animate: { opacity: 1 }, exit: { opacity: 0 }, transition: { duration: 0.1 } };

/** One tooltip for the whole window, driven by data-tip attributes. */
export function Tooltips() {
  const [tip, setTip] = useState<{ text: string; x: number; y: number; above: boolean } | null>(null);
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const hide = () => {
      clearTimeout(timer);
      setTip(null);
    };
    const over = (e: Event) => {
      const el = (e.target as Element | null)?.closest?.("[data-tip]");
      hide();
      const text = el?.getAttribute("data-tip");
      if (!el || !text) return;
      timer = setTimeout(() => {
        const r = el.getBoundingClientRect();
        if (!r.width) return;
        const above = r.bottom + 34 > innerHeight;
        setTip({ text, x: Math.min(innerWidth - 8, Math.max(8, r.left + r.width / 2)), y: above ? r.top - 6 : r.bottom + 6, above });
      }, 450);
    };
    document.addEventListener("pointerover", over);
    document.addEventListener("pointerdown", hide, true);
    document.addEventListener("wheel", hide, { passive: true });
    return () => {
      hide();
      document.removeEventListener("pointerover", over);
      document.removeEventListener("pointerdown", hide, true);
      document.removeEventListener("wheel", hide);
    };
  }, []);
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !tip) return;
    const half = el.offsetWidth / 2;
    el.style.left = `${Math.min(innerWidth - half - 6, Math.max(half + 6, tip.x))}px`;
  }, [tip]);
  if (!tip) return null;
  return (
    <div
      ref={ref}
      role="tooltip"
      className={cx("pointer-events-none fixed z-[90] max-w-80 -translate-x-1/2 break-words rounded-sm border border-line-strong bg-raised px-2 py-1 text-2xs text-text", tip.above && "-translate-y-full")}
      style={{ left: tip.x, top: tip.y }}
    >
      {tip.text}
    </div>
  );
}

export function ContextMenu() {
  const menu = useUi((s) => s.menu);
  const set = useUi((s) => s.set);
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !menu) return;
    el.style.left = `${Math.min(menu.x, innerWidth - el.offsetWidth - 6)}px`;
    el.style.top = `${Math.min(menu.y, innerHeight - el.offsetHeight - 6)}px`;
    el.querySelector("button")?.focus();
  }, [menu]);
  if (!menu) return null;
  const close = () => set({ menu: null });
  const step = (by: number) => {
    const items = [...ref.current!.querySelectorAll<HTMLButtonElement>("button:not(:disabled)")];
    items[(items.indexOf(document.activeElement as HTMLButtonElement) + by + items.length) % items.length]?.focus();
  };
  return (
    <div className="fixed inset-0 z-[70]" onPointerDown={close} onContextMenu={(e) => (e.preventDefault(), close())}>
      <div
        ref={ref}
        role="menu"
        onPointerDown={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") step(1);
          else if (e.key === "ArrowUp") step(-1);
          else return;
          e.preventDefault();
        }}
        className="absolute min-w-52 rounded-lg border border-line-strong bg-raised p-1 shadow-lg shadow-black/40"
      >
        {menu.items.map((item) => (
          <button
            key={item.label}
            type="button"
            role="menuitem"
            disabled={item.disabled}
            onClick={() => (close(), item.run())}
            className={cx(
              "flex h-7 w-full items-center gap-2 rounded-sm px-2 text-left text-xs enabled:hover:bg-line focus-visible:bg-line focus-visible:outline-none",
              item.danger && "text-critical",
              item.separated && "relative mt-2 before:absolute before:inset-x-1 before:-top-1 before:border-t before:border-line",
            )}
          >
            <span className="flex-1">{item.label}</span>
            {item.hint && <kbd className="font-sans text-2xs text-muted">{item.hint}</kbd>}
          </button>
        ))}
      </div>
    </div>
  );
}

function DialogBox({ dialog }: { dialog: Dialog }) {
  const [value, setValue] = useState(dialog.input?.value ?? "");
  const [ticked, setTicked] = useState(false);
  const [option, setOption] = useState(true);
  const accept = () => dialog.resolve(dialog.option ? (option ? "on" : "off") : value);
  const box = useRef<HTMLFormElement>(null);
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    (box.current?.querySelector<HTMLElement>("input,textarea") ?? box.current?.querySelector<HTMLElement>("[data-cancel]"))?.focus();
    return () => before?.focus?.();
  }, []);
  const blocked = (dialog.input?.required && !value.trim()) || (!!dialog.acknowledge && !ticked);
  return (
    <motion.div {...fade} className="fixed inset-0 z-[60] flex items-center justify-center bg-black/55 p-6" onPointerDown={(e) => e.target === e.currentTarget && dialog.resolve(null)}>
      <form
        ref={box}
        role="dialog"
        aria-modal="true"
        aria-label={dialog.title}
        className="flex max-h-full w-[460px] max-w-full flex-col gap-3 overflow-auto rounded-lg border border-line-strong bg-panel p-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (!blocked) accept();
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter" && e.ctrlKey && !blocked) accept();
          if (e.key !== "Tab") return;
          const items = [...box.current!.querySelectorAll<HTMLElement>("button:not(:disabled),input,textarea")];
          const edge = e.shiftKey ? items[0] : items.at(-1);
          if (document.activeElement === edge) {
            e.preventDefault();
            (e.shiftKey ? items.at(-1) : items[0])?.focus();
          }
        }}
      >
        <h2 className="text-base">{dialog.title}</h2>
        {dialog.body && <div className="flex flex-col gap-2 text-xs leading-relaxed text-dim">{dialog.body}</div>}
        {dialog.input && (
          <label className="flex flex-col gap-1.5 text-xs text-dim">
            {dialog.input.label}
            {dialog.input.multiline
              ? <textarea className="field" rows={5} value={value} onChange={(e) => setValue(e.target.value)} />
              : <input className="field" value={value} onChange={(e) => setValue(e.target.value)} />}
          </label>
        )}
        {dialog.option && <Checkbox checked={option} onChange={setOption}>{dialog.option}</Checkbox>}
        {dialog.acknowledge && <Checkbox checked={ticked} onChange={setTicked}>{dialog.acknowledge}</Checkbox>}
        <div className="mt-1 flex justify-end gap-2">
          <Button data-cancel onClick={() => dialog.resolve(null)}>Cancel</Button>
          <Button type="submit" variant={dialog.danger ? "danger" : "primary"} disabled={blocked}>{dialog.confirm}</Button>
        </div>
      </form>
    </motion.div>
  );
}

export function Dialogs() {
  const dialog = useUi((s) => s.dialog);
  return <AnimatePresence>{dialog && <DialogBox key={dialog.title} dialog={dialog} />}</AnimatePresence>;
}

export function Toasts() {
  const { toasts, dismiss } = useUi();
  return (
    <div className="pointer-events-none fixed bottom-9 right-3 z-[80] flex w-80 flex-col gap-2" aria-live="polite">
      <AnimatePresence>
        {toasts.map((t) => (
          <motion.div key={t.id} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.14 }}
            className="pointer-events-auto flex items-start gap-2 rounded-lg border border-line-strong bg-raised p-2.5 text-xs">
            <span className={cx("mt-1.5 size-1.5 shrink-0 rounded-full", t.level === "error" ? "bg-critical" : t.level === "warning" ? "bg-warning" : "bg-success")} />
            <span className="selectable min-w-0 flex-1 break-words leading-relaxed">{t.message}</span>
            {t.action && <Button variant="ghost" className="h-5 px-1.5" onClick={() => (dismiss(t.id), t.action!.run())}>{t.action.label}</Button>}
            <IconButton label="Dismiss" className="size-5" onClick={() => dismiss(t.id)}><X size={12} /></IconButton>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}
