import { WASI, File, OpenFile, PreopenDirectory, ConsoleStdout } from "@bjorn3/browser_wasi_shim";
import type { Image } from "../lief/types";
import { cache, cached, save, pack, lookup } from "./index-cache";

self.onmessage = async ({ data: { data, image, persistent = true } }: MessageEvent<{ data: ArrayBuffer; image: Image; persistent?: boolean }>) => {
  let db: IDBDatabase | undefined;
  try {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
    const key = `arm64-cfg-2:${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
    try { if (persistent) db = await cache(); const hit = db ? await cached(db, key) : undefined; if (hit) { lookup(hit, 0); self.postMessage({ result: hit, cached: true }, { transfer: [hit] }); return; } } catch { /* Indexing also works without persistent storage. */ }
    const response = await fetch("/disasm/disasm.wasm");
    if (!response.ok) throw new Error("Disassembler assets are missing");
    const module = await WebAssembly.compile(await response.arrayBuffer());
    const sections = image.sections.filter((section) => section.permissions.includes("x") && section.file_size >= 4 && (image.info.format === "ELF" ? !!((section.flags ?? 0) & 4) : !!((section.flags ?? 0) & 0x80000400)));
    const roots = image.functions.map((fn) => Number(fn.address));
    const ranges = [...image.segments, ...image.sections.filter((s) => s.permissions.includes("r"))];
    const mapped = (value: number) => Number.isSafeInteger(value) && ranges.some((s) => value >= Number(s.address) && value - Number(s.address) < s.size);
    const rows: [number, number, number][] = [];
    for (const [i, section] of sections.entries()) {
      self.postMessage({ progress: i / sections.length });
      if (!Number.isSafeInteger(section.offset) || section.offset < 0 || section.offset + section.file_size > data.byteLength) throw new Error("Executable section exceeds file bounds");
      const output = new File([]);
      const errors: string[] = [];
      const wasi = new WASI(["igf-disasm", "scan", section.address], [], [new OpenFile(new File([])), ConsoleStdout.lineBuffered(() => {}), ConsoleStdout.lineBuffered((line) => errors.push(line)),
        new PreopenDirectory("/work", new Map([["input", new File(new Uint8Array(data, section.offset, section.file_size))], ["roots", new File(new TextEncoder().encode(JSON.stringify(roots.filter((pc) => pc >= Number(section.address) && pc < Number(section.address) + section.file_size))))], ["output", output]]))], { debug: false });
      const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi.wasiImport });
      if (wasi.start(instance as Parameters<WASI["start"]>[0]) !== 0) throw new Error(errors.join("\n") || "Reference scan failed");
      const view = new DataView(output.data.buffer, output.data.byteOffset, output.data.byteLength);
      for (let at = 0; at + 20 <= view.byteLength; at += 20) {
        const to = Number(view.getBigUint64(at, true)), from = Number(view.getBigUint64(at + 8, true)), kind = view.getUint32(at + 16, true);
        if (mapped(to) && Number.isSafeInteger(from)) rows.push([to, from, kind]);
      }
    }
    const result = pack(rows);
    if (db) { try { await save(db, key, result); } catch { /* A full cache must not hide scan results. */ } }
    self.postMessage({ result, cached: false }, { transfer: [result] });
  } catch (error) { self.postMessage({ error: error instanceof Error ? error.message : String(error) }); }
  finally { db?.close(); }
};
