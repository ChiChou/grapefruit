/**
 * Web Worker that runs radare2 WASM with browser WASI shim.
 * Provides an RPC interface for R2 commands from the main thread.
 */
import {
  WASI,
  PreopenDirectory,
  File,
  OpenFile,
  ConsoleStdout,
} from "@bjorn3/browser_wasi_shim";
import * as cache from "./store";

const R2_VERSION = "6.1.2.fe5b097.r2-r2hermes.5faf591-r2flutter.6793505";

interface R2Exports {
  memory: WebAssembly.Memory;
  malloc: (size: number) => number;
  free: (ptr: number) => void;
  r_core_new: () => number;
  r_core_cmd_str: (core: number, cmd: number) => number;
  r_core_task_sync_begin: (core: number) => void;
}

let wasi: WASI;
let workDir: PreopenDirectory;
let ex: R2Exports;
let corePtr = 0;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function allocStr(s: string): number {
  const bytes = encoder.encode(s + "\0");
  const ptr = ex.malloc(bytes.length);
  new Uint8Array(ex.memory.buffer, ptr, bytes.length).set(bytes);
  return ptr;
}

function readStr(ptr: number): string {
  if (!ptr) return "";
  const buf = new Uint8Array(ex.memory.buffer);
  let end = ptr;
  while (buf[end] !== 0) end++;
  return decoder.decode(buf.subarray(ptr, end));
}

function rawCmd(command: string): string {
  const cmdPtr = allocStr(command);
  const resPtr = ex.r_core_cmd_str(corePtr, cmdPtr);
  ex.free(cmdPtr);
  const result = readStr(resPtr);
  if (resPtr) ex.free(resPtr);
  return result;
}

async function loadWasm(): Promise<ArrayBuffer> {
  const cached = await cache.get(R2_VERSION);
  if (cached) return cached;
  const response = await fetch("/radare2.wasm");
  if (!response.ok) throw new Error(`Could not load radare2 (${response.status})`);
  const data = await response.arrayBuffer();
  await cache.put(R2_VERSION, data);
  return data;
}

type Request =
  | { id: number; type: "init" }
  | {
      id: number;
      type: "loadFile";
      name: string;
      data: ArrayBuffer;
      analyze?: boolean;
    }
  | { id: number; type: "cmd"; command: string };

self.onmessage = async (e: MessageEvent<Request>) => {
  const msg = e.data;
  try {
    switch (msg.type) {
      case "init": {
        // Set up in-memory filesystem
        workDir = new PreopenDirectory("/work", new Map());

        const stdin = new OpenFile(new File([]));
        const stdout = ConsoleStdout.lineBuffered(() => {});
        const stderr = ConsoleStdout.lineBuffered(() => {});

        wasi = new WASI(
          ["radare2"],
          [],
          [stdin, stdout, stderr, workDir],
        );

        // Load WASM
        const wasmBytes = await loadWasm();

        const module = await WebAssembly.compile(wasmBytes);

        // Add missing sock_accept if not in shim
        const imports = wasi.wasiImport as Record<string, Function>;
        if (!imports.sock_accept) imports.sock_accept = () => -1;

        const instance = await WebAssembly.instantiate(module, {
          wasi_snapshot_preview1: imports,
        });

        wasi.initialize(instance as any);
        ex = instance.exports as unknown as R2Exports;

        // Initialize R2 core
        corePtr = ex.r_core_new();
        if (!corePtr) throw new Error("r_core_new() failed");

        rawCmd("e io.cache=1");
        rawCmd("e scr.color=0");
        ex.r_core_task_sync_begin(corePtr);

        self.postMessage({ id: msg.id, ok: true });
        break;
      }

      case "loadFile": {
        if (!ex || !corePtr) throw new Error("Not initialized");

        // Write file to in-memory VFS
        const fileData = new Uint8Array(msg.data);
        const name = msg.name.replace(/[^a-zA-Z0-9._-]/g, "_") || "input";
        workDir.dir.contents.set(name, new File(fileData));

        // Open in R2
        rawCmd("o--");
        rawCmd(`o /work/${name}`);
        rawCmd("e scr.color=0");
        if (msg.analyze !== false) rawCmd("aaa");

        self.postMessage({ id: msg.id, ok: true });
        break;
      }

      case "cmd": {
        if (!ex || !corePtr) throw new Error("Not initialized");
        const result = rawCmd(msg.command);
        self.postMessage({ id: msg.id, ok: true, result });
        break;
      }

      default:
        throw new Error(`Unknown message type: ${(msg as any).type}`);
    }
  } catch (e) {
    self.postMessage({
      id: msg.id,
      ok: false,
      error: e instanceof Error ? e.message : String(e),
    });
  }
};
