import React, { useMemo, useState } from "react";
import { DockContext } from "../../src/context/DockContext";
import type { AddPanelOptions, DockviewApi } from "dockview";
import type { View } from "../../src/lib/disasm/panels";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SessionContext } from "../../src/context/SessionContext";
import { LiveDisassembly } from "../../src/components/shared/LiveDisassembly";
import "../../src/index.css";

const params = new URLSearchParams(location.search);
const base = BigInt(params.get("base") ?? "0x100000000");
const address = `0x${(base + BigInt(params.get("offset") ?? "0x400")).toString(16)}`;
const memory = new ArrayBuffer(0x20000);
const view = new DataView(memory);
for (let offset = 0; offset < memory.byteLength; offset += 4) view.setUint32(offset, 0xd503201f, true);
new Uint8Array(memory, 0, 0x400).fill(0);
const str = (offset: number, value: string) => new Uint8Array(memory).set(new TextEncoder().encode(value + "\0"), offset);
for (const [at, value] of [[0, 0xfeedfacf], [4, 0x100000c], [16, 2], [20, 256], [32, 0x19], [36, 232], [96, 2], [264, 0x1b], [268, 24]]) view.setUint32(at, value, true);
str(40, "__TEXT");
view.setBigUint64(56, 0x100000000n, true);
view.setBigUint64(64, BigInt(memory.byteLength), true);
view.setBigUint64(80, BigInt(memory.byteLength), true);
for (const [at, name, offset, size] of [[104, "__text", 0x400, 0x800], [184, "__cstring", 0x1000, 0x1000]] as const) {
  str(at, name); str(at + 16, "__TEXT"); view.setBigUint64(at + 32, 0x100000000n + BigInt(offset), true); view.setBigUint64(at + 40, BigInt(size), true); view.setUint32(at + 48, offset, true);
}
const words = [0x90000008, 0x92401c21, 0x91400508, 0xf9400100, 0x92401c42, 0x91008000, 0x9400003a, 0xb5000061, 0xd503201f, 0x14000003, 0xd2800020, 0xd503201f, 0xd65f03c0];
words.forEach((word, i) => view.setUint32(0x400 + i * 4, word, true));
if (params.has("indirect")) view.setUint32(0x400, 0xd61f0120, true);
view.setUint32(0x500, 0xd503201f, true); view.setUint32(0x504, 0xd65f03c0, true);
view.setBigUint64(0x1000, base + 0x1100n, true); str(0x1120, "hello from memory");
const symbols = [
  { address: `0x${(base + 0x400n).toString(16)}`, size: 0x34, name: "dispatch", kind: "function" },
  { address: `0x${(base + 0x500n).toString(16)}`, size: 8, name: "handler", kind: "function" },
  { address: `0x${(base + 0x1120n).toString(16)}`, size: 18, name: "message", kind: "object" },
];
const reads: { address: string; size: number }[] = [];
Object.assign(window, { memoryReads: reads });
const api = {
  info: { processInfo: async () => ({ arch: params.get("arch") ?? "arm64", platform: "darwin" }) },
  symbol: { index: async () => symbols, functions: async () => symbols.filter((s) => s.kind === "function") },
  memory: {
    addressInfo: async () => ({ module: { base: `0x${base.toString(16)}`, name: "Fixture", path: "/app/Fixture", size: memory.byteLength }, range: { base: `0x${base.toString(16)}`, size: memory.byteLength, protection: "r-x" } }),
    references: async (items: { address: string; size?: number }[]) => items.map((item) => {
      const offset = Number(BigInt(item.address) - base);
      return { address: item.address, name: symbols.find((s) => s.address === item.address)?.name ?? null, value: item.size && offset >= 0 && offset + item.size <= memory.byteLength ? `0x${view.getBigUint64(offset, true).toString(16)}` : undefined, text: offset === 0x1120 ? "hello from memory" : undefined };
    }),
    dump: async (at: string, size: number) => {
      if (params.has("slow")) await new Promise((resolve) => setTimeout(resolve, 600));
      const offset = Number(BigInt(at) - base); reads.push({ address: at, size });
      if (offset < 0 || offset >= memory.byteLength) throw new Error("Outside segment");
      return memory.slice(offset, Math.min(offset + size, memory.byteLength));
    },
  },
};
const session = { platform: "fruity", device: "fixture", identifier: "fixture", pid: 42, status: "ready", fruity: api, droid: null, socket: { id: "fixture" } } as unknown as React.ContextType<typeof SessionContext>;
function App() {
  const [tabs, setTabs] = useState<AddPanelOptions[]>([{ id: "binary:/app/Fixture:linear", component: "disassembly", title: "Fixture: Disassembly", params: { address, view: "linear", panelId: "binary:/app/Fixture:linear" } }]);
  const [active, setActive] = useState("binary:/app/Fixture:linear");
  const dock = useMemo(() => {
    const open = (tab: AddPanelOptions) => { setTabs((tabs) => tabs.some((item) => item.id === tab.id) ? tabs.map((item) => item.id === tab.id ? tab : item) : [...tabs, tab]); setActive(tab.id); };
    return {
      api: { getPanel: (id: string) => ({ api: { setTitle: (title: string) => setTabs((tabs) => tabs.some((tab) => tab.id === id && tab.title !== title) ? tabs.map((tab) => tab.id === id ? { ...tab, title } : tab) : tabs) } }) } as unknown as DockviewApi,
      openFilePanel: open, openSingletonPanel: open, resetLayout: () => {},
    };
  }, []);
  return <DockContext.Provider value={dock}><div style={{ height: "100vh", display: "flex", flexDirection: "column" }}>
    <div role="tablist" style={{ height: 32, display: "flex", gap: 12 }}>{tabs.map((tab) => <button key={tab.id} role="tab" aria-selected={tab.id === active} onClick={() => setActive(tab.id)}>{tab.title}</button>)}</div>
    {tabs.map((tab) => <div key={tab.id} role="tabpanel" aria-label={tab.title} style={{ display: tab.id === active ? "block" : "none", flex: 1, minHeight: 0 }}><LiveDisassembly address={tab.params!.address} initialMode={tab.params!.view as View} name={tab.params!.name} panelId={tab.params!.panelId} selection={tab.params!.selection} request={tab.params!.request} /></div>)}
  </div></DockContext.Provider>;
}
createRoot(document.getElementById("root")!).render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><SessionContext.Provider value={session}><App /></SessionContext.Provider></QueryClientProvider>);
