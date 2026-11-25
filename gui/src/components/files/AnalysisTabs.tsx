import { useId, useRef, useEffect, useState, type ReactNode } from "react";
import { ChevronDown, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuTrigger, DropdownMenuContent, DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { canLeave } from "@/lib/close-document";
import { key } from "@/lib/analysis/model";
import type { Location } from "@/lib/analysis/types";

export function AnalysisTabs({ tabs, active, label, select, close, children }: {
  tabs: Location[]; active: Location; label(tab: Location): string;
  select(tab: Location): void; close(tab: Location): void; children(tab: Location, toolbar: HTMLElement | null): ReactNode;
}) {
  const id = useId();
  const [toolbar, setToolbar] = useState<HTMLDivElement | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const strip = useRef<HTMLDivElement>(null);
  const [overflow, setOverflow] = useState(false);
  const activeKey = key(active);
  const [visited, setVisited] = useState(() => new Set([activeKey]));
  useEffect(() => { setVisited((previous) => previous.has(activeKey) ? previous : new Set([...previous, activeKey])); }, [activeKey]);
  const tabId = (tab: Location) => `${id}:${key(tab)}`;
  const closeTab = (tab: Location) => {
    const panel = root.current?.querySelector<HTMLElement>(`[id="${CSS.escape(`${tabId(tab)}:panel`)}"]`);
    if (canLeave(panel ?? null)) close(tab);
  };
  useEffect(() => {
    const element = strip.current;
    if (!element) return;
    const reveal = () => {
      setOverflow(element.scrollWidth > element.clientWidth);
      element.querySelector('[aria-selected="true"]')?.parentElement?.scrollIntoView({ block: "nearest", inline: "nearest" });
    };
    reveal();
    const observer = new ResizeObserver(reveal);
    observer.observe(element);
    return () => observer.disconnect();
  }, [activeKey, tabs.length]);
  return <div ref={root} className="flex h-full min-h-0 min-w-0 flex-col" onKeyDown={(event) => {
    if (event.defaultPrevented || event.nativeEvent.isComposing || event.repeat) return;
    if (event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey && event.code === "KeyW") {
      event.preventDefault(); event.stopPropagation(); closeTab(active);
    }
  }}>
    <div hidden={!tabs.length} className="flex h-9 min-w-0 shrink-0 border-b"><div ref={strip} role="tablist" aria-label="Analysis documents" className="flex min-w-0 flex-1 overflow-x-auto bg-muted/20" onKeyDown={(event) => {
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
    </div>{overflow && <DropdownMenu><DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" className="h-full shrink-0 rounded-none border-l" aria-label="Open documents" title="Open documents" />}><ChevronDown className="size-4" /></DropdownMenuTrigger><DropdownMenuContent align="end" className="w-64">{tabs.map((tab) => <DropdownMenuItem key={key(tab)} aria-current={key(tab) === activeKey ? "true" : undefined} onClick={() => select(tab)}><span className="truncate">{label(tab)}</span></DropdownMenuItem>)}</DropdownMenuContent></DropdownMenu>}<div ref={setToolbar} role="toolbar" aria-label="Document controls" className="flex shrink-0 items-center gap-1 border-l px-1" /></div>
    <div hidden={active.section !== "overview"} className="min-h-0 flex-1 overflow-auto">{children({ section: "overview" }, active.section === "overview" ? toolbar : null)}</div>
    {tabs.map((tab) => <div key={key(tab)} id={`${tabId(tab)}:panel`} role="tabpanel" aria-labelledby={tabId(tab)} tabIndex={0} hidden={key(tab) !== activeKey} className="min-h-0 flex-1 overflow-hidden outline-none">{(visited.has(key(tab)) || key(tab) === activeKey) && children(tab, key(tab) === activeKey ? toolbar : null)}</div>)}
  </div>;
}
