import { useId, useRef, useEffect, useState, type ReactNode } from "react";
import { X } from "lucide-react";
import { canLeave } from "@/lib/close-document";
import { key } from "@/lib/analysis/model";
import type { Location } from "@/lib/analysis/types";

export function AnalysisTabs({ tabs, active, label, select, close, children }: {
  tabs: Location[]; active: Location; label(tab: Location): string;
  select(tab: Location): void; close(tab: Location): void; children(tab: Location): ReactNode;
}) {
  const id = useId();
  const root = useRef<HTMLDivElement>(null);
  const activeKey = key(active);
  const [visited, setVisited] = useState(() => new Set([activeKey]));
  useEffect(() => { setVisited((previous) => previous.has(activeKey) ? previous : new Set([...previous, activeKey])); }, [activeKey]);
  const tabId = (tab: Location) => `${id}:${key(tab)}`;
  const closeTab = (tab: Location) => {
    const panel = root.current?.querySelector<HTMLElement>(`[id="${CSS.escape(`${tabId(tab)}:panel`)}"]`);
    if (canLeave(panel ?? null)) close(tab);
  };
  useEffect(() => { root.current?.querySelector('[role="tab"][aria-selected="true"]')?.scrollIntoView({ block: "nearest", inline: "nearest" }); }, [activeKey]);
  return <div ref={root} className="flex h-full min-h-0 min-w-0 flex-col" onKeyDown={(event) => {
    if (event.defaultPrevented || event.nativeEvent.isComposing || event.repeat) return;
    if (event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey && event.code === "KeyW") {
      event.preventDefault(); event.stopPropagation(); closeTab(active);
    }
  }}>
    {tabs.length > 0 && <div role="tablist" aria-label="Analysis documents" className="flex h-9 min-w-0 shrink-0 overflow-x-auto border-b bg-muted/30" onKeyDown={(event) => {
      if (event.altKey || event.ctrlKey || event.metaKey) return;
      const buttons = [...event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
      const index = buttons.indexOf(event.target as HTMLButtonElement);
      if (index < 0) return;
      let next = index;
      if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") next = 0;
      else if (event.key === "End") next = tabs.length - 1;
      else if (event.key === "Delete") { event.preventDefault(); closeTab(tabs[index]); return; }
      else return;
      event.preventDefault(); buttons[next].focus(); select(tabs[next]);
    }}>
      {tabs.map((tab, index) => {
        const name = label(tab);
        const selected = key(tab) === activeKey;
        return <div key={key(tab)} role="presentation" className={`group flex shrink-0 items-center border-r border-t-2 ${selected ? "border-t-primary bg-background" : "border-t-transparent text-muted-foreground"}`}>
          <button id={tabId(tab)} role="tab" type="button" aria-selected={selected} aria-controls={`${tabId(tab)}:panel`} tabIndex={selected || (active.section === "overview" && index === 0) ? 0 : -1} title={`${tab.section} · ${name}`} className="h-full max-w-56 truncate px-3 text-xs outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring" onClick={() => select(tab)} onAuxClick={(event) => { if (event.button === 1) { event.preventDefault(); closeTab(tab); } }}>{name}</button>
          {tab.section !== "overview" && <button type="button" aria-label={`Close ${name}`} title="Close tab (Alt+W)" className="mr-1 flex size-6 items-center justify-center rounded hover:bg-accent focus-visible:ring-1 focus-visible:ring-ring" onClick={() => closeTab(tab)}><X className="size-3" /></button>}
        </div>;
      })}
    </div>}
    <div hidden={active.section !== "overview"} className="min-h-0 flex-1 overflow-auto">{children({ section: "overview" })}</div>
    {tabs.map((tab) => <div key={key(tab)} id={`${tabId(tab)}:panel`} role="tabpanel" aria-labelledby={tabId(tab)} tabIndex={0} hidden={key(tab) !== activeKey} className="min-h-0 flex-1 overflow-hidden outline-none">{(visited.has(key(tab)) || key(tab) === activeKey) && children(tab)}</div>)}
  </div>;
}
