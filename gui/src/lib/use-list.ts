import { useCallback, useEffect, useRef, type KeyboardEvent, type RefObject } from "react";

const indexOf = (item: HTMLElement, rows: HTMLElement[]) => item.dataset.navIndex === undefined ? rows.indexOf(item) : Number(item.dataset.navIndex);

export function useList(root: RefObject<HTMLElement | null>, options: { count?: number; scroll?: (index: number) => void; grid?: boolean; selector?: string } = {}) {
  const active = useRef(0);
  const pending = useRef<number | null>(null);
  const selector = options.selector ?? "[data-nav-index]";
  const items = useCallback(() => [...(root.current?.querySelectorAll<HTMLElement>(selector) ?? [])].filter((item) => item.getClientRects().length > 0), [root, selector]);
  useEffect(() => {
    const host = root.current;
    if (!host) return;
    const sync = () => {
      const rows = items();
      const selected = rows.find((row) => indexOf(row, rows) === active.current) ?? rows[0];
      rows.forEach((row) => { row.tabIndex = row === selected ? 0 : -1; });
      const target = rows.find((row) => indexOf(row, rows) === pending.current);
      if (target) { pending.current = null; target.focus(); target.scrollIntoView({ block: "nearest", inline: "nearest" }); }
    };
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(host, { childList: true, subtree: true });
    return () => observer.disconnect();
  }, [root, items, options.count]);
  return {
    onFocusCapture(event: React.FocusEvent<HTMLElement>) {
      const row = (event.target as HTMLElement).closest<HTMLElement>(selector);
      if (!row || !root.current?.contains(row)) return;
      const rows = items();
      active.current = indexOf(row, rows);
      rows.forEach((item) => { item.tabIndex = item === row ? 0 : -1; });
    },
    onKeyDown(event: KeyboardEvent<HTMLElement>) {
      if (event.defaultPrevented || event.nativeEvent.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
      const target = event.target as HTMLElement;
      if (target.closest('input, textarea, select, [contenteditable="true"], [role="slider"], [role="combobox"]')) return;
      const row = target.closest<HTMLElement>(selector);
      if (!row || !root.current?.contains(row)) return;
      const rows = items();
      const count = options.count ?? rows.length;
      const index = indexOf(row, rows);
      const top = rows[0]?.getBoundingClientRect().top;
      const columns = options.grid ? Math.max(1, rows.filter((r) => Math.abs(r.getBoundingClientRect().top - top) < 2).length) : 1;
      let next: number;
      switch (event.key) {
        case "ArrowDown": next = index + columns; break;
        case "ArrowUp": next = index - columns; break;
        case "ArrowRight": if (!options.grid) { if (row.getAttribute("aria-expanded") === "false") { event.preventDefault(); row.click(); } return; } next = index + 1; break;
        case "ArrowLeft": if (!options.grid) { if (row.getAttribute("aria-expanded") === "true") { event.preventDefault(); row.click(); } return; } next = index - 1; break;
        case "Home": next = 0; break;
        case "End": next = count - 1; break;
        case "PageDown": next = index + columns * 10; break;
        case "PageUp": next = index - columns * 10; break;
        case "Enter": case " ": {
          if (target !== row || row.matches("button, a")) return;
          const action = row.querySelector<HTMLElement>(event.key === " " ? '[data-row-select]' : '[data-row-action]');
          event.preventDefault(); (action ?? row).click(); return;
        }
        default: return;
      }
      event.preventDefault(); event.stopPropagation();
      next = Math.max(0, Math.min(count - 1, next));
      active.current = next;
      const found = rows.find((item) => indexOf(item, rows) === next);
      if (found) { found.focus(); found.scrollIntoView({ block: "nearest", inline: "nearest" }); }
      else { pending.current = next; options.scroll?.(next); }
    },
  };
}
