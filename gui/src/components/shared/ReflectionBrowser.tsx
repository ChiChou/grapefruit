import { createContext, useContext, useMemo, useState, type ReactNode } from "react";
import type { AddPanelOptions } from "dockview";
import { ArrowLeft, ArrowRight, ExternalLink, X } from "lucide-react";
import { DockContext, useDock } from "@/context/DockContext";
import { Button } from "@/components/ui/button";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { FruityClassDetailTab } from "@/components/tabs/FruityClassDetailTab";
import { ObjCProtocolTab } from "@/components/tabs/ObjCProtocolTab";
import { SwiftRuntimeTab } from "@/components/tabs/SwiftRuntimeTab";
import { ReflectionControls } from "./ReflectionHeader";

const details = new Set(["classDetail", "protocolDetail", "swiftRuntime"]);
const InspectorContext = createContext<ReactNode>(null);
const SelectionContext = createContext<string | undefined>(undefined);
export const useReflection = () => useContext(SelectionContext);

export function ReflectionResults({ children }: { children: ReactNode }) {
  const inspector = useContext(InspectorContext);
  return <ResizablePanelGroup orientation="horizontal" className="min-h-0 flex-1">
    <ResizablePanel id="results" defaultSize="35%" minSize="220px"><div className="flex h-full min-w-0 flex-col overflow-hidden">{children}</div></ResizablePanel>
    {inspector && <><ResizableHandle withHandle /><ResizablePanel id="reflection" defaultSize="65%" minSize="380px">{inspector}</ResizablePanel></>}
  </ResizablePanelGroup>;
}

export function ReflectionBrowser({ children }: { children: ReactNode }) {
  const dock = useDock();
  const [history, setHistory] = useState<{ items: AddPanelOptions[]; index: number }>({ items: [], index: -1 });
  const selected = history.items[history.index];
  const context = useMemo(() => {
    const open = (options: AddPanelOptions) => {
      if (!details.has(options.component)) { dock.openFilePanel(options); return; }
      setHistory((state) => state.items[state.index]?.id === options.id ? state : { items: [...state.items.slice(0, state.index + 1), options], index: state.index + 1 });
    };
    return { ...dock, openFilePanel: open, openSingletonPanel: open };
  }, [dock]);
  const inspector = selected ? (
          <ReflectionControls.Provider value={{ navigation: <>
        <Button size="icon-xs" variant="ghost" aria-label="Back in reflection history" disabled={history.index <= 0} onClick={() => setHistory((state) => ({ ...state, index: state.index - 1 }))}><ArrowLeft /></Button>
        <Button size="icon-xs" variant="ghost" aria-label="Forward in reflection history" disabled={history.index >= history.items.length - 1} onClick={() => setHistory((state) => ({ ...state, index: state.index + 1 }))}><ArrowRight /></Button>
        </>, actions: <>
        <Button size="icon-xs" variant="ghost" title="Open in tab" aria-label="Open reflection in tab" onClick={() => dock.openFilePanel(selected)}><ExternalLink /></Button>
        <Button size="icon-xs" variant="ghost" aria-label="Close reflection inspector" onClick={() => setHistory({ items: [], index: -1 })}><X /></Button>
        </> }}>
            <div className="h-full min-h-0 overflow-auto" key={selected.id}>
              {selected.component === "classDetail" && <FruityClassDetailTab params={{ className: selected.params!.className }} />}
              {selected.component === "protocolDetail" && <ObjCProtocolTab params={{ name: selected.params!.name }} />}
              {selected.component === "swiftRuntime" && <SwiftRuntimeTab params={{ typeId: selected.params!.typeId }} />}
            </div>
          </ReflectionControls.Provider>
  ) : null;
  return <DockContext.Provider value={context}><SelectionContext.Provider value={selected?.id}><InspectorContext.Provider value={inspector}>{children}</InspectorContext.Provider></SelectionContext.Provider></DockContext.Provider>;
}
