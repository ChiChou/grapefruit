/**
 * React hooks for browser-side radare2 analysis.
 * File analysis for formats that still use radare2.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import * as r2 from "./client";
import * as ansi from "@/lib/ansi";
import type { CFGNode, CFGEdge } from "@/components/shared/CFGView";

// Re-export types from old use-dex-r2.ts for compatibility
export interface DexClass {
  addr: string;
  name: string;
  superclass: string;
  size: number;
  methods: DexMethod[];
  fields: DexField[];
}

export interface DexMethod {
  addr: string;
  index: number;
  flags: string;
  signature: string;
  name: string;
}

export interface DexField {
  addr: string;
  flags: string;
  signature: string;
  name: string;
}

export interface R2Function {
  addr: string;
  name: string;
  size: number;
}

export interface DexString {
  index: number;
  value: string;
  vaddr: number;
}

export interface StringXref {
  addr: string;
  fcnAddr: number;
  fcnName: string;
}

export function parseIc(text: string): DexClass[] {
  const classes: DexClass[] = [];
  let current: DexClass | null = null;

  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    if (trimmed.includes(" class ") && trimmed.includes(" :: ")) {
      const classMatch = trimmed.match(
        /^(0x[0-9a-f]+)\s+\[.*?\]\s+(\d+)\s+java\s+class\s+\d+\s+(\S+)\s+::\s+(\S+)/,
      );
      if (classMatch) {
        current = {
          addr: classMatch[1],
          size: parseInt(classMatch[2], 10),
          name: classMatch[3],
          superclass: classMatch[4],
          methods: [],
          fields: [],
        };
        classes.push(current);
      }
      continue;
    }

    if (!current) continue;

    const methodMatch = trimmed.match(
      /^(0x[0-9a-f]+)\s+java\s+method\s+(\d+)\s+(\S+)\s+(\S+)/,
    );
    if (methodMatch) {
      const signature = methodMatch[4];
      const nameMatch = signature.match(/\.method\.([^(]+)/);
      current.methods.push({
        addr: methodMatch[1],
        index: parseInt(methodMatch[2], 10),
        flags: methodMatch[3],
        signature,
        name: nameMatch ? nameMatch[1] : signature,
      });
      continue;
    }

    const fieldMatch = trimmed.match(
      /^(0x[0-9a-f]+)\s+java\s+var\s+\d+\s+(\S+)\s+(\S+)/,
    );
    if (fieldMatch) {
      const sig = fieldMatch[3];
      const nameMatch = sig.match(/\.sfield_(.+?):|\.ifield_(.+?):/);
      current.fields.push({
        addr: fieldMatch[1],
        flags: fieldMatch[2],
        signature: sig,
        name: nameMatch ? (nameMatch[1] ?? nameMatch[2]) : sig,
      });
    }
  }

  return classes;
}

/**
 * Hook for static DEX/APK file analysis in the browser.
 * Replaces useDexR2Session (Socket.IO).
 */
export function useR2File(opts: {
  data: ArrayBuffer | null;
  name: string;
}) {
  const [binType, setBinType] = useState("");
  const [arch, setArch] = useState("");
  const [bits, setBits] = useState(0);
  const [classes, setClasses] = useState<DexClass[]>([]);
  const [functions, setFunctions] = useState<R2Function[]>([]);
  const [strings, setStrings] = useState<DexString[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isReady, setIsReady] = useState(false);
  const ready = useRef(false);

  useEffect(() => {
    if (!opts.data) return;

    let cancelled = false;
    setIsLoading(true);
    setError(null);

    (async () => {
      try {
        await r2.init();
        if (cancelled) return;

        const copy = opts.data!.slice(0);
        await r2.loadFile(opts.name, copy);
        if (cancelled) return;

        const [icText, aflJson, strJson, infoJson] = await Promise.all([
          r2.cmd("ic"),
          r2.cmd("aflj"),
          r2.cmd("izj"),
          r2.cmd("ij"),
        ]);
        if (cancelled) return;

        try {
          const info = JSON.parse(infoJson);
          setBinType(info?.bin?.type ?? info?.core?.type ?? "");
          setArch(info?.bin?.arch ?? "");
          setBits(info?.bin?.bits ?? 0);
        } catch { /* ignore */ }

        setClasses(parseIc(icText));

        try {
          const parsed = JSON.parse(aflJson);
          const fns: R2Function[] = Array.isArray(parsed)
            ? parsed.map((f: any) => ({
                addr: `0x${(f.offset ?? f.addr ?? 0).toString(16)}`,
                name: f.name ?? `fcn.${(f.offset ?? 0).toString(16)}`,
                size: f.size ?? 0,
              }))
            : [];
          setFunctions(fns);
        } catch {
          setFunctions([]);
        }

        try {
          const parsed: Array<{ vaddr: number; string: string }> = JSON.parse(strJson);
          setStrings(parsed.map((s, i) => ({ index: i, value: s.string, vaddr: s.vaddr })));
        } catch {
          setStrings([]);
        }

        ready.current = true;
        setIsReady(true);
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (!cancelled) setIsLoading(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [opts.data, opts.name]);

  const cmd = useCallback(
    async (command: string, output?: "plain" | "html"): Promise<string> => {
      if (!ready.current) throw new Error("not ready");
      if (output === "html") {
        const raw = await r2.cmd(`e scr.color=1; ${command}; e scr.color=0`);
        return ansi.toHtml(raw);
      }
      return r2.cmd(command);
    },
    [],
  );

  const disassemble = useCallback(
    (address: string, output?: "plain" | "html") =>
      cmd(`s ${address}; af; pdf`, output),
    [cmd],
  );

  const cfg = useCallback(
    async (address: string): Promise<{ nodes: CFGNode[]; edges: CFGEdge[] } | null> => {
      const raw = await cmd(`s ${address}; af; agfj`);
      try {
        const arr = JSON.parse(raw);
        const fn = arr?.[0];
        if (!fn?.blocks) return null;

        const nodes: CFGNode[] = [];
        const edges: CFGEdge[] = [];
        for (const block of fn.blocks) {
          const id = `bb_${block.addr.toString(16)}`;
          const lines = (block.ops ?? []).map(
            (op: any) => op.disasm ?? `0x${op.offset.toString(16)}`,
          );
          nodes.push({ id, label: `0x${block.addr.toString(16)}`, lines });
          if (block.jump !== undefined) {
            edges.push({
              from: id,
              to: `bb_${block.jump.toString(16)}`,
              type: block.fail !== undefined ? "true" : "unconditional",
            });
          }
          if (block.fail !== undefined) {
            edges.push({
              from: id,
              to: `bb_${block.fail.toString(16)}`,
              type: "false",
            });
          }
        }
        return { nodes, edges };
      } catch {
        return null;
      }
    },
    [cmd],
  );

  const xrefs = useCallback(
    async (vaddr: number): Promise<StringXref[]> => {
      if (!vaddr) return [];
      const raw = await cmd(`axtj @ 0x${vaddr.toString(16)}`);
      try {
        const refs: Array<{ from: number; fcn_addr?: number; fcn_name?: string }> =
          JSON.parse(raw);
        return refs.map((ref) => ({
          addr: `0x${(ref.from ?? 0).toString(16)}`,
          fcnAddr: ref.fcn_addr ?? 0,
          fcnName: ref.fcn_name ?? "",
        }));
      } catch {
        return [];
      }
    },
    [cmd],
  );

  const funcXrefs = useCallback(
    async (address: string): Promise<StringXref[]> => {
      if (!address) return [];
      const raw = await cmd(`axtj @ ${address}`);
      try {
        const refs: Array<{ from: number; fcn_addr?: number; fcn_name?: string }> =
          JSON.parse(raw);
        return refs.map((ref) => ({
          addr: `0x${(ref.from ?? 0).toString(16)}`,
          fcnAddr: ref.fcn_addr ?? 0,
          fcnName: ref.fcn_name ?? "",
        }));
      } catch {
        return [];
      }
    },
    [cmd],
  );

  return { binType, arch, bits, classes, functions, strings, isLoading, error, isReady, cmd, disassemble, cfg, xrefs, funcXrefs };
}
