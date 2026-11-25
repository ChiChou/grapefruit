import Java from "frida-java-bridge";
import { chain } from "./chain.js";

export function perform<T>(fn: () => T): T {
  let result!: T;
  let error: unknown;
  Java.perform(() => {
    try {
      result = fn();
    } catch (e) {
      error = e;
    }
  });
  if (error !== undefined) throw error;
  return result;
}

type AnyMethod = Java.MethodDispatcher | Java.Method;

export type HookCallback = (
  original: AnyMethod,
  self: Java.Wrapper,
  args: unknown[],
) => unknown;

const chains = new Map<string, { method: Java.Method; previous: Java.Method["implementation"]; calls: ReturnType<typeof chain<[Java.Wrapper, unknown[]], unknown>> }>();

export function hook(method: AnyMethod, fn: HookCallback): InvocationListener {
  if ("overloads" in method) {
    const listeners: InvocationListener[] = [];
    try { for (const overload of method.overloads) listeners.push(hook(overload, fn)); }
    catch (error) { listeners.forEach((listener) => listener.detach()); throw error; }
    return { detach: () => listeners.forEach((listener) => listener.detach()) };
  }
  const id = `${method.holder.$className}.${method.methodName}(${method.argumentTypes.map((arg) => arg.className).join(",")})`;
  let entry = chains.get(id);
  if (!entry) {
    const previous = method.implementation;
    const calls = chain<[Java.Wrapper, unknown[]], unknown>((self, args) => previous ? previous.apply(self, args) : method.call(self, ...args));
    method.implementation = function (this: Java.Wrapper, ...args: unknown[]) { return calls.call(this, args); };
    entry = { method, previous, calls };
    chains.set(id, entry);
  }
  const remove = entry.calls.add((next) => {
    const original = new Proxy(method, { get(target, key, receiver) {
      if (key === "call") return (self: Java.Wrapper, ...args: unknown[]) => next(self, args);
      if (key === "apply") return (self: Java.Wrapper, args: unknown[]) => next(self, args);
      return Reflect.get(target, key, receiver);
    } });
    return (self, args) => fn(original, self, args);
  });
  let attached = true;
  return { detach() {
    if (!attached) return;
    const remaining = remove();
    if (!remaining) { entry.method.implementation = entry.previous; chains.delete(id); }
    attached = false;
  } };
}

export function bt(limit = 16): string[] {
  try {
    const { frames } = Java.backtrace({ limit });
    return frames.map(
      (f) => `${f.className}.${f.methodName}(${f.fileName}:${f.lineNumber})`,
    );
  } catch {
    return [];
  }
}
