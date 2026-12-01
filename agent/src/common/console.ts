export interface Value { type: string; description: string; id?: string; truncated?: boolean }
export interface Property { name: string; key: string; symbol: boolean; value?: Value; getter?: boolean; setter?: boolean; enumerable: boolean }
export interface Properties { items: Property[]; total: number; next?: number; prototype?: Value }
export interface Bytes { items: number[]; total: number; offset: number; next?: number }
export interface Completion { items: string[]; prefix: string }

// This factory can run inside either the Frida agent or an inspected JavaScript context.
export function inspector() {
  const refs = new Map<string, unknown>();
  let ids = new WeakMap<object, string>();
  let sequence = 0;
  const epoch = Date.now().toString(36) + Math.random().toString(36).slice(2);
  const limit = 2000;
  function remember(value: unknown) {
    const object = value !== null && (typeof value === "object" || typeof value === "function");
    const previous = object ? ids.get(value as object) : undefined;
    if (previous && refs.has(previous)) return previous;
    const id = `${epoch}:${++sequence}`;
    refs.set(id, value);
    if (object) ids.set(value as object, id);
    if (refs.size > limit) refs.delete(refs.keys().next().value!);
    return id;
  }
  function read(id: string) {
    if (!refs.has(id)) throw new Error("Value reference expired. Evaluate the expression again.");
    return refs.get(id);
  }
  function safe(text: string) {
    let result = "";
    for (let i = 0; i < text.length; i++) {
      const unit = text.charCodeAt(i);
      const next = text.charCodeAt(i + 1);
      if (unit >= 0xd800 && unit <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
        result += text.slice(i, i + 2);
        i++;
      } else if (unit >= 0xd800 && unit <= 0xdfff) {
        result += "\\u" + unit.toString(16).padStart(4, "0");
      } else {
        result += text[i];
      }
    }
    return result;
  }
  function value(input: unknown): Value {
    const type = input === null ? "null" : typeof input;
    if (type === "object" || type === "function") {
      let description = type === "function" ? "ƒ function" : "Object";
      if (Array.isArray(input)) description = `Array(${Object.getOwnPropertyDescriptor(input, "length")?.value ?? "?"})`;
      else if (Object.prototype.toString.call(input) === "[object ArrayBuffer]") description = `ArrayBuffer(${new Uint8Array(input as ArrayBuffer).byteLength})`;
      return { type, description, id: remember(input) };
    }
    const text = typeof input === "number" && Object.is(input, -0) ? "-0" : String(input);
    const end = text.charCodeAt(199) >= 0xd800 && text.charCodeAt(199) <= 0xdbff && text.charCodeAt(200) >= 0xdc00 && text.charCodeAt(200) <= 0xdfff ? 199 : 200;
    const preview = safe(text.slice(0, end));
    return { type, description: preview, ...(text.length > 200 || safe(text) !== text || type === "symbol" ? { id: remember(input) } : {}), ...(text.length > 200 ? { truncated: true } : {}) };
  }
  function properties(id: string, start: number): Properties {
    const input = read(id) as object;
    const keys = Reflect.ownKeys(input);
    const offset = Math.max(0, Math.floor(start || 0));
    const items = keys.slice(offset, offset + 100).map((key): Property => {
      const descriptor = Object.getOwnPropertyDescriptor(input, key);
      const symbol = typeof key === "symbol";
      const property: Property = { name: safe(String(key)), key: symbol ? remember(key) : JSON.stringify(key), symbol, enumerable: !!descriptor?.enumerable };
      if (!descriptor) return { ...property, value: { type: "unavailable", description: "Property no longer exists" } };
      if ("value" in descriptor) property.value = value(descriptor.value);
      else { property.getter = !!descriptor.get; property.setter = !!descriptor.set; }
      return property;
    });
    const prototype = Object.getPrototypeOf(input);
    return { items, total: keys.length, ...(offset + 100 < keys.length ? { next: offset + 100 } : {}), ...(prototype === null ? {} : { prototype: value(prototype) }) };
  }
  function property(input: unknown, key: string) {
    let current = input;
    for (let depth = 0; current !== null && current !== undefined && depth < 16; depth++) {
      const descriptor = Object.getOwnPropertyDescriptor(Object(current), key);
      if (descriptor) return "value" in descriptor ? descriptor.value : undefined;
      current = Object.getPrototypeOf(current);
    }
  }
  function bytes(id: string, start: number): Bytes {
    const input = read(id);
    if (Object.prototype.toString.call(input) !== "[object ArrayBuffer]") throw new Error("Value is not an ArrayBuffer.");
    const view = new Uint8Array(input as ArrayBuffer);
    const offset = Math.max(0, Math.min(view.byteLength, Math.floor(start || 0)));
    const end = Math.min(view.byteLength, offset + 256);
    return { items: Array.from(view.subarray(offset, end)), total: view.byteLength, offset, ...(end < view.byteLength ? { next: end } : {}) };
  }
  function names(input: unknown) {
    const items = new Set<string>();
    let current = input;
    for (let depth = 0; current !== null && current !== undefined && depth < 16; depth++) {
      for (const key of Reflect.ownKeys(Object(current))) if (typeof key === "string") items.add(safe(key));
      current = Object.getPrototypeOf(current);
    }
    return [...items];
  }
  function complete(code: string): Completion {
    const member = code.match(/(?:^|[^\w$])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\.([A-Za-z_$][\w$]*)?$/);
    const root = member ? undefined : code.match(/([A-Za-z_$][\w$]*)$/);
    const prefix = member?.[2] ?? root?.[1] ?? "";
    let target: unknown = globalThis;
    if (member) for (const part of member[1].split(".")) {
      target = property(target, part);
      if (target === undefined || target === null) return { items: [], prefix };
    }
    return { items: names(target).filter((item) => item.startsWith(prefix) && item !== prefix).sort().slice(0, 200), prefix };
  }
  return (op: string, input: unknown, extra?: unknown): string => {
    try {
      if (op === "capture") return JSON.stringify({ value: value(input) });
      if (op === "properties") return JSON.stringify(properties(String(input), Number(extra)));
      if (op === "text") {
        const item = read(String(input));
        const text = typeof item === "function" ? Function.prototype.toString.call(item) : String(item);
        if (text.length > 1000000) throw new Error("Value exceeds the 1,000,000 character inspection limit.");
        return JSON.stringify({ text: JSON.stringify(text), encoding: "json" });
      }
      if (op === "getter") {
        const request = JSON.parse(String(extra)) as { key: string; symbol: boolean };
        const key = request.symbol ? read(request.key) as symbol : JSON.parse(request.key) as string;
        const object = read(String(input)) as object;
        const descriptor = Object.getOwnPropertyDescriptor(object, key);
        if (!descriptor?.get) throw new Error("Getter no longer exists.");
        return JSON.stringify({ value: value(Reflect.apply(descriptor.get, object, [])) });
      }
      if (op === "bytes") return JSON.stringify(bytes(String(input), Number(extra)));
      if (op === "globals") return JSON.stringify(names(globalThis).sort());
      if (op === "complete") return JSON.stringify(complete(String(input)));
      if (op === "clear") { refs.clear(); ids = new WeakMap(); return "{}"; }
      throw new Error("Unknown inspector operation");
    } catch (error) { return JSON.stringify({ error: safe(String(error)) }); }
  };
}
