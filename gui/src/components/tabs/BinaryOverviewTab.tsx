import { useState } from "react";
import type { ViewProps } from "@/lib/workspace";
import { usePlatformQuery } from "@/lib/queries";
import { useR2 } from "@/context/R2Context";
import { useDock } from "@/context/DockContext";
import { panel } from "@/lib/disasm/panels";
import { run } from "@/lib/disasm/client";
import type { Headers } from "@/lib/disasm/types";
import { digest } from "@/lib/disasm/store";
import { entropy, format } from "@/lib/disasm/overview";
import { Button } from "@/components/ui/button";

export function BinaryOverviewTab({ params }: ViewProps<{ modulePath?: string }>) {
  const { addr } = useR2();
  const { openFilePanel } = useDock();
  const [chosen, setChosen] = useState("");
  const modules = usePlatformQuery(["modules"], (api) => api.symbol.modules(), { retry: false });
  const selected = modules.data?.find((mod) => /^0x[\da-f]+$/i.test(addr) && BigInt(addr) >= BigInt(mod.base) && BigInt(addr) < BigInt(mod.base) + BigInt(mod.size));
  const path = chosen || params?.modulePath || selected?.path || modules.data?.find((mod) => mod.main)?.path || modules.data?.[0]?.path;
  const mod = modules.data?.find((item) => item.path === path);
  const overview = usePlatformQuery(["module-overview", mod?.path ?? "", mod?.base ?? ""], async (api) => {
    if (!mod) throw new Error("Select a loaded module");
    const [info, layout, exports, sample] = await Promise.all([
      api.info.processInfo(), api.symbol.layout(mod.path), api.symbol.exports(mod.path),
      api.memory.dump(mod.base, Math.min(mod.size, 65536)).then(async (data) => {
        if (!data?.byteLength) throw new Error("Could not read the module header");
        let headers: Headers | undefined;
        try { headers = await run<Headers>({ mode: "headers", address: mod.base, data }, AbortSignal.timeout(10000)); } catch { /* Runtime layout also supports non-ARM64 modules. */ }
        return { size: data.byteLength, hash: await digest(data), entropy: entropy(new Uint8Array(data)), format: headers?.format ?? format(data), identity: headers?.identity };
      }).catch((error: unknown) => ({ error: error instanceof Error ? error.message : String(error) })),
    ]);
    return { info, layout, exports, sample };
  }, { enabled: !!mod, retry: false, refetchOnWindowFocus: false });
  const data = overview.data;
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex shrink-0 items-center gap-2 border-b p-2"><select aria-label="Overview module" value={path ?? ""} onChange={(event) => setChosen(event.target.value)} className="min-w-0 flex-1 rounded border bg-background px-2 py-1 text-xs">{modules.data?.map((mod) => <option key={mod.path} value={mod.path}>{mod.name}</option>)}</select><Button size="sm" variant="ghost" disabled={!mod || overview.isFetching} onClick={() => void overview.refetch()}>Refresh</Button></div>
    {(modules.error || overview.error) && <p role="alert" className="p-3 text-xs text-destructive">{modules.error?.message ?? overview.error?.message}</p>}
    {!data && !modules.error && !overview.error && <p role="status" className="p-3 text-xs">{modules.data?.length === 0 ? "No loaded modules" : "Loading binary overview…"}</p>}
    {data && mod && <div className="min-h-0 flex-1 overflow-auto p-4 space-y-4 text-xs">
      <section aria-label="Module information" className="space-y-1"><h3 className="font-medium">{mod.name}</h3><p className="break-all text-muted-foreground">{mod.path}</p><p>{data.info.arch} · {data.info.pointerSize * 8}-bit · {data.info.platform}{"format" in data.sample ? ` · ${data.sample.format}` : ""}</p><p className="font-mono">{mod.base} · {mod.size.toLocaleString()} bytes{mod.version ? ` · ${mod.version}` : ""}</p>{"identity" in data.sample && data.sample.identity && <p className="font-mono break-all">Image ID: {data.sample.identity}</p>}</section>
      {"error" in data.sample ? <p role="alert" className="text-destructive">{data.sample.error}</p> : <section aria-label="Memory sample" className="space-y-2"><h3 className="font-medium">Memory sample · {data.sample.size.toLocaleString()} bytes at {mod.base}</h3><p className="break-all font-mono">SHA-256: {data.sample.hash}</p><div className="text-muted-foreground">Entropy (bits per byte)</div><svg aria-label="Memory sample entropy" viewBox={`0 0 ${data.sample.entropy.length} 8`} preserveAspectRatio="none" className="h-12 w-full rounded bg-muted">{data.sample.entropy.map((value, index) => <rect key={index} x={index} y={8 - value} width={1} height={value} fill="currentColor" className="text-primary" />)}</svg></section>}
      {data.layout.issues.map((issue, index) => <p role="status" className="text-muted-foreground" key={index}>{issue}</p>)}
      <section><h3 className="mb-2 font-medium">Sections ({data.layout.sections.length})</h3>{data.layout.partial && <p role="status">Section list is truncated.</p>}<table className="w-full text-left"><thead><tr className="border-b"><th className="py-1">Name</th><th>Address</th><th>File offset</th><th>Size</th><th>Access</th></tr></thead><tbody>{data.layout.sections.map((section) => <tr key={`${section.id}:${section.addr}`} className="border-b font-mono"><td className="py-1">{section.name}</td><td><button className="hover:underline" onClick={() => openFilePanel(panel(mod, section.protection.includes("x") ? "linear" : "hex", section.addr))}>{section.addr}</button></td><td>{section.offset ?? "—"}</td><td>{section.size.toLocaleString()}</td><td>{section.protection}</td></tr>)}</tbody></table></section>
      <section><h3 className="mb-2 font-medium">Exports ({data.exports.length})</h3><div className="max-h-64 overflow-auto">{data.exports.map((item, index) => <div key={`${item.addr}:${index}`} className="flex gap-3 py-0.5 font-mono"><button className="shrink-0 hover:underline" onClick={() => openFilePanel(panel(mod, item.type === "f" ? "linear" : "hex", item.addr))}>{item.addr}</button><span className="break-all">{item.demangled || item.name}</span></div>)}</div></section>
    </div>}
  </div>;
}
