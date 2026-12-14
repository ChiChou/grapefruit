import ObjC from "frida-objc-bridge";

import { getGlobalExport } from "@/lib/polyfill.js";
import { BaseMessage, bt } from "./context.js";
import type { NativeHookSignature } from "../../contracts/common/hooks/native.js";
export type { NativeHookSignature };

const hooked = new Map<string | null, Map<string, InvocationListener | null>>();
const addresses = new Map<string, string>();
const signatures = new Map<string | null, Map<string, NativeHookSignature>>();

function formatArg(arg: NativePointer, type: string): string {
  switch (type) {
    case "char":
    case "int8":
      return ((arg.toInt32() << 24) >> 24).toString();
    case "uchar":
    case "uint8":
      return (arg.toUInt32() & 0xff).toString();
    case "int16":
      return ((arg.toInt32() << 16) >> 16).toString();
    case "uint16":
      return (arg.toUInt32() & 0xffff).toString();
    case "int":
    case "int32":
      return arg.toInt32().toString();
    case "uint":
    case "uint32":
      return arg.toUInt32().toString();
    case "long":
    case "ssize_t":
      return Process.pointerSize === 4 ? arg.toInt32().toString() : int64(arg.toString()).toString();
    case "ulong":
    case "size_t":
      return Process.pointerSize === 4 ? arg.toUInt32().toString() : uint64(arg.toString()).toString();
    case "int64":
      return Process.pointerSize === 8 ? int64(arg.toString()).toString() : `${arg} (raw word)`;
    case "uint64":
      return Process.pointerSize === 8 ? uint64(arg.toString()).toString() : `${arg} (raw word)`;
    case "float":
    case "double":
      return `${arg} (raw word; floating-point registers require a custom hook)`;
    case "bool":
      return arg.toInt32() !== 0 ? "true" : "false";
    case "char *": {
      if (arg.isNull()) return "NULL";
      try { return JSON.stringify(arg.readUtf8String()); }
      catch { return `${arg} (unreadable string)`; }
    }
    case "id": {
      if (arg.isNull()) return "nil";
      try { if (ObjC.available) return new ObjC.Object(arg).toString(); }
      catch { /* Fall back to the pointer when the template does not match. */ }
      return arg.toString();
    }
    default:
      return arg.toString();
  }
}

function formatRetval(retval: NativePointer, type: string): string {
  if (type === "void") return "void";
  return formatArg(retval, type);
}

/**
 * Hook a native function by module and name.
 * @param module Module path (null for global/any module lookup)
 * @param name Function name
 * @param sig Optional type signature for argument/return logging
 */
export function hook(
  module: string | null,
  name: string,
  sig?: NativeHookSignature,
): void {
  // Check if already hooked
  {
    const functions = hooked.get(module);
    if (!functions) {
      hooked.set(module, new Map());
    } else if (functions.get(name)) {
      return;
    }
  }

  // Find the export
  const addr: NativePointer | null = module
    ? (Process.findModuleByName(module)?.findExportByName(name) ?? null)
    : getGlobalExport(name);

  if (!addr)
    throw new Error(`Export ${name} not found${module ? ` in ${module}` : ""}`);

  sig ??= signatures.get(module)?.get(name);

  // Store signature for snapshot/restore
  if (sig) {
    if (!signatures.has(module)) signatures.set(module, new Map());
    signatures.get(module)!.set(name, sig);
  }

  const symbolName = module ? `${module}!${name}` : name;
  const listener = Interceptor.attach(addr, {
    onEnter(args) {
      let line = `${name}(`;
      const argParts: string[] = [];
      if (sig) {
        for (let i = 0; i < sig.args.length; i++) {
          argParts.push(`${sig.args[i]}: ${formatArg(args[i], sig.args[i])}`);
        }
      }
      line += argParts.join(", ") + ")";

      send({
        subject: "hook",
        category: "native",
        symbol: symbolName,
        dir: "enter",
        line,
        backtrace: bt(this.context),
        extra: { module, name },
      } satisfies BaseMessage);
    },
    onLeave(retval) {
      let line = `${name}()`;
      if (sig) {
        line += ` -> ${formatRetval(retval, sig.returns)}`;
      }

      send({
        subject: "hook",
        category: "native",
        symbol: symbolName,
        dir: "leave",
        line,
        backtrace: bt(this.context),
        extra: { module, name },
      } satisfies BaseMessage);
    },
  });

  hooked.get(module)!.set(name, listener);
  addresses.set(JSON.stringify([module, name]), addr.strip().toString());
}

/**
 * Unhook a native function.
 * @param module Module path (null for global lookup)
 * @param name Function name
 */
export function unhook(module: string | null, name: string): void {
  const functions = hooked.get(module);
  if (!functions) return;

  const listener = functions.get(name);
  listener?.detach();
  functions.delete(name);
  addresses.delete(JSON.stringify([module, name]));

  if (functions.size === 0) {
    hooked.delete(module);
  }

  // Clean up stored signature
  const sigs = signatures.get(module);
  if (sigs) {
    sigs.delete(name);
    if (sigs.size === 0) signatures.delete(module);
  }
}

/**
 * List all active native hooks with optional signatures.
 */
export function list(includeDisabled = false): Array<{
  active: boolean;
  module: string | null;
  name: string;
  sig?: NativeHookSignature;
}> {
  const result: Array<{
    active: boolean;
    module: string | null;
    name: string;
    sig?: NativeHookSignature;
  }> = [];

  for (const [module, functions] of hooked) {
    for (const [name, listener] of functions) {
      if (!includeDisabled && !listener) continue;
      const sig = signatures.get(module)?.get(name);
      result.push({ module, name, sig, active: !!listener });
    }
  }

  return result;
}

export function enable(module: string | null, name: string, enabled: boolean): void {
  const functions = hooked.get(module);
  if (!functions?.has(name)) throw new Error("Hook has not been added");
  if (enabled) hook(module, name, signatures.get(module)?.get(name));
  else {
    functions.get(name)?.detach();
    functions.set(name, null);
  }
}

export function locations() {
  const all = list().map((hook) => ({ name: hook.name, module: hook.module, address: addresses.get(JSON.stringify([hook.module, hook.name])) }));
  return { capturedAt: Date.now(), items: all.slice(0, 2000), partial: all.length > 2000 };
}
