import React from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SessionContext } from "../../src/context/SessionContext";
import { DockContext } from "../../src/context/DockContext";
import { R2Provider, useR2 } from "../../src/context/R2Context";
import { R2HexTab } from "../../src/components/tabs/R2HexTab";
import { BinariesTab } from "../../src/components/tabs/BinariesTab";
import { MemoryMapsTab } from "../../src/components/tabs/MemoryMapsTab";
import { BinaryOverviewTab } from "../../src/components/tabs/BinaryOverviewTab";
import "../../src/index.css";

const params = new URLSearchParams(location.search);
const base = 0xffff000000001000n;
const hex = (offset: number) => `0x${(base + BigInt(offset)).toString(16)}`;
const modules = [
  { name: "Fixture", path: "/app/Fixture", base: hex(0), size: 4096, main: true, version: "1" },
  { name: "Library", path: "/lib/Library", base: hex(8192), size: 4096, main: false, version: null },
];
const calls: { method: string; args: unknown[] }[] = [];
const call = <T,>(method: string, value: T) => async (...args: unknown[]) => { calls.push({ method, args }); return value; };
const api = {
  info: { processInfo: call("info.processInfo", { arch: params.get("arch") ?? "arm64", platform: "darwin", pointerSize: 8, pageSize: 4096 }) },
  symbol: {
    modules: call("symbol.modules", modules),
    dependencies: call("symbol.dependencies", ["/lib/Library"]),
    layout: async (path: string) => {
      calls.push({ method: "symbol.layout", args: [path] });
      const mod = modules.find((item) => item.path === path)!;
      return { ...mod, capturedAt: 1, partial: false, issues: [], segments: [], sections: [{ id: "text", name: "__text", addr: mod.base, size: 256, fileSize: 256, offset: "0x0", protection: "r-x" }, { id: "data", name: "__data", addr: `0x${(BigInt(mod.base) + 256n).toString(16)}`, size: 256, fileSize: 256, offset: "0x100", protection: "rw-" }] };
    },
    exports: call("symbol.exports", [{ name: "exported_function", demangled: "", addr: hex(0), type: "f" }]),
  },
  memory: {
    regions: call("memory.regions", { items: [{ base: hex(0), size: 4096, protection: "r-x", module: "Fixture" }, { base: hex(8192), size: 4096, protection: "rw-", module: null }], total: 2, truncated: false, capturedAt: 1 }),
    dump: async (address: string, size: number) => {
      calls.push({ method: "memory.dump", args: [address, size] });
      if (params.has("unreadable")) throw new Error("Mapping is not readable");
      const data = new Uint8Array(Math.min(size, 4096));
      data.set([0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 1]);
      if (data.length >= 56) {
        const view = new DataView(data.buffer);
        view.setUint32(16, 1, true); view.setUint32(20, 24, true);
        view.setUint32(32, 0x1b, true); view.setUint32(36, 24, true);
        data.fill(7, 40, 56);
      }
      return data.buffer;
    },
  },
};
Object.assign(window, { calls, opened: [] });
const platform = params.get("platform") ?? "fruity";
const session = { platform, device: "fixture", identifier: "fixture", pid: 42, status: "ready", fruity: platform === "fruity" ? api : null, droid: platform === "droid" ? api : null, socket: { id: "fixture" } } as unknown as React.ContextType<typeof SessionContext>;
const dock = { openFilePanel: (tab: unknown) => (window as any).opened.push(tab) } as React.ContextType<typeof DockContext>;
localStorage.setItem("r2-addr:tools-fixture", JSON.stringify(hex(0)));
function App() {
  const { seek } = useR2();
  const view = params.get("view");
  return <div style={{ height: "100vh", display: "flex", flexDirection: "column" }}><button onClick={() => seek(hex(8192))}>Seek next module</button><div style={{ flex: 1, minHeight: 0 }}>{view === "hex" ? <R2HexTab /> : view === "binaries" ? <BinariesTab /> : view === "maps" ? <MemoryMapsTab /> : <BinaryOverviewTab />}</div></div>;
}
createRoot(document.getElementById("root")!).render(<QueryClientProvider client={new QueryClient()}><SessionContext.Provider value={session}><DockContext.Provider value={dock}><R2Provider storageKey="tools-fixture"><App /></R2Provider></DockContext.Provider></SessionContext.Provider></QueryClientProvider>);
