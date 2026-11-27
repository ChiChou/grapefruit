import type { Value } from "./plist.ts";

export const limits = { objects: 10000, fields: 50000, depth: 32, issues: 100, text: 2048 };
export type Field = { name: string; value: string; target?: number; invalid?: boolean; cycle?: boolean };
export type Node = { id: number; type: string; summary: string; fields: Field[]; contents?: Field[]; incoming: number[] };
export type Archive = { nodes: Node[]; roots: Field[]; issues: string[]; edges: number; cycles: number };
export type Behavior = { id: number; kind: "class" | "predicate" | "expression"; type: string; name?: string; base?: string; source?: string };

type Dict = { [key: string]: Value };
const dict = (value: unknown): value is Dict => !!value && typeof value === "object" && !Array.isArray(value);
const clip = (value: string) => value.length > limits.text ? `${value.slice(0, limits.text)}…` : value;
const uid = (value: unknown): value is { "CF$UID": Value } => dict(value) && Object.hasOwn(value, "CF$UID") && Object.keys(value).length === 1;

export function detects(value: unknown): boolean {
  return dict(value) && value.$archiver === "NSKeyedArchiver";
}

function text(archive: Archive, target?: number, value?: string) {
  const node = target === undefined ? undefined : archive.nodes[target];
  const raw = node?.fields.find((field) => field.name === "NS.bytes" || field.name === "NS.string")?.value ?? node?.summary ?? value;
  if (!raw) return;
  const quoted = raw.match(/^("(?:[^"\\]|\\.)*")(?: \(\d+ bytes(?:, preview)?\))?$/);
  if (!quoted) return raw.startsWith("#") || raw === "Dictionary" ? undefined : raw;
  try { return JSON.parse(quoted[1]) as string; } catch { return; }
}

export function behaviors(archive: Archive): Behavior[] {
  return archive.nodes.flatMap((node): Behavior[] => {
    if (node.type === "UIClassSwapper") {
      const field = (name: string) => node.fields.find((item) => item.name === name);
      const runtime = field("UIClassName"), base = field("UIOriginalClassName");
      return [{ id: node.id, kind: "class", type: node.type, name: text(archive, runtime?.target, runtime?.value), base: text(archive, base?.target, base?.value) }];
    }
    const type = node.type.toLowerCase();
    const format = node.fields.find((field) => /(?:^|\.)(?:predicate)?format$/i.test(field.name));
    const source = format ? text(archive, format.target, format.value) : undefined;
    const context = source ? { source } : {};
    if (type.includes("predicate")) return [{ id: node.id, kind: "predicate", type: node.type, ...context }];
    if (type.includes("expression")) return [{ id: node.id, kind: "expression", type: node.type, ...context }];
    return [];
  }).slice(0, limits.objects);
}

export function inspect(value: unknown): Archive {
  if (!dict(value) || value.$archiver !== "NSKeyedArchiver") throw new Error("Not an NSKeyedArchiver archive.");
  if (!Array.isArray(value.$objects) || !dict(value.$top)) throw new Error("Archive requires an $objects array and $top dictionary.");
  if (value.$objects.length > limits.objects) throw new Error("Archive exceeds the 10,000 object inspection limit.");
  const objects = value.$objects;
  const issues: string[] = [];
  const report = (message: string) => { if (issues.length < limits.issues) issues.push(message); };
  if (value.$version !== 100000) report(`Unrecognized archive version: ${clip(String(value.$version))}`);
  if (objects[0] !== "$null") report("Object #0 is not the expected $null sentinel.");
  const ref = (value: Value): number | undefined => {
    if (!uid(value)) return;
    const index = value["CF$UID"];
    return typeof index === "number" && Number.isSafeInteger(index) && index >= 0 && index < objects.length ? index : undefined;
  };
  const label = (value: Value): string => {
    if (value === null) return "null";
    if (Array.isArray(value)) return `Array / ${value.length} items`;
    if (dict(value)) {
      if (typeof value.$data === "string") return `Data / ${Math.max(0, Math.floor(value.$data.length * 3 / 4) - (value.$data.endsWith("==") ? 2 : value.$data.endsWith("=") ? 1 : 0))} bytes`;
      if (typeof value.$date === "string") return clip(value.$date);
      if (typeof value.$integer === "string") return `${clip(value.$integer)} (integer exceeds JS precision)`;
      if (typeof value.$real === "string") return `${clip(value.$real)} (non-finite real)`;
      return "Dictionary";
    }
    return clip(String(value));
  };
  let budget = limits.fields;
  const fields = (value: Value, owner: string): Field[] => {
    const rows: Field[] = [];
    const seen = new WeakSet<object>();
    const walk = (item: Value, name: string, depth: number) => {
      if (--budget < 0) throw new Error("Archive exceeds the 50,000 attribute inspection limit.");
      if (depth > limits.depth) { report(`${owner}: inline nesting exceeds 32 levels.`); rows.push({ name, value: "Nesting limit", invalid: true }); return; }
      if (uid(item)) {
        const target = ref(item);
        if (target === undefined) report(`${owner} ${name}: invalid object reference.`);
        rows.push({ name, target, value: target === undefined ? `Invalid UID: ${label(item["CF$UID"])}` : `#${target}`, invalid: target === undefined });
      } else if (item !== null && typeof item === "object" && !(dict(item) && ["$data", "$date", "$integer", "$real"].some((key) => Object.hasOwn(item, key)))) {
        if (seen.has(item)) { report(`${owner} ${name}: circular inline value.`); rows.push({ name, value: "Circular inline value", invalid: true }); return; }
        seen.add(item);
        const entries = Object.entries(item);
        if (!entries.length) rows.push({ name, value: Array.isArray(item) ? "[]" : "{}" });
        for (const [key, child] of entries) walk(child, clip(Array.isArray(item) ? `${name}[${key}]` : name ? `${name}.${key}` : key), depth + 1);
        seen.delete(item);
      } else {
        const invalid = typeof item === "number" && (!Number.isFinite(item) || Number.isInteger(item) && !Number.isSafeInteger(item));
        if (invalid) report(`${owner} ${name}: number is outside JavaScript's safe range.`);
        rows.push({ name, value: label(item), invalid });
      }
    };
    walk(value, "", 0);
    return rows;
  };
  const nodes = objects.map((object, id): Node => {
    const descriptor = dict(object) && object.$class !== undefined ? ref(object.$class) : undefined;
    const metadata = descriptor !== undefined ? objects[descriptor] : undefined;
    const type = id === 0 && object === "$null" ? "null" : dict(metadata) && typeof metadata.$classname === "string" ? clip(metadata.$classname) : dict(object) && typeof object.$classname === "string" ? `Class / ${clip(object.$classname)}` : Array.isArray(object) ? "array" : object === null ? "null" : typeof object;
    let summary = label(object);
    if (dict(object)) {
      if (typeof object["NS.string"] === "string") summary = clip(object["NS.string"]);
      if (Array.isArray(object["NS.objects"])) summary = `${object["NS.objects"].length} items`;
      if (typeof object["NS.time"] === "number") {
        const time = (object["NS.time"] + 978307200) * 1000;
        if (!Number.isFinite(time) || Math.abs(time) > 8640000000000000) report(`#${id}: date is outside the supported range.`);
        else summary = new Date(time).toISOString();
      }
      for (const key of ["NS.boolval", "NS.intval", "NS.dblval", "NS.data"]) if (object[key] !== undefined) summary = label(object[key]);
    }
    const attributes = fields(object, `#${id}`);
    let contents: Field[] | undefined;
    if (dict(object) && Array.isArray(object["NS.objects"])) {
      const values = object["NS.objects"];
      const keys = Array.isArray(object["NS.keys"]) ? object["NS.keys"] : undefined;
      if (keys && keys.length !== values.length) report(`#${id}: dictionary key/value counts differ.`);
      contents = values.map((item, index) => {
        if (--budget < 0) throw new Error("Archive exceeds the 50,000 attribute inspection limit.");
        const key = keys?.[index];
        const keyId = key === undefined ? undefined : ref(key);
        const resolved = keyId === undefined ? key : objects[keyId];
        const name = resolved === undefined ? `[${index}]` : typeof resolved === "string" ? clip(resolved) : dict(resolved) && typeof resolved["NS.string"] === "string" ? clip(resolved["NS.string"]) : keyId !== undefined ? `Key #${keyId}` : label(resolved);
        const target = ref(item);
        return { name, value: target === undefined ? label(item) : `#${target}`, target, invalid: uid(item) && target === undefined };
      });
      if (keys) summary = `${values.length} entries`;
    }
    return { id, type, summary, fields: attributes, contents, incoming: [] };
  });
  const roots = fields(value.$top, "$top");
  let edges = 0, cycles = 0;
  for (const node of nodes) for (const field of node.fields) if (field.target !== undefined) { nodes[field.target].incoming.push(node.id); edges++; }
  const color = new Uint8Array(nodes.length);
  for (const node of nodes) {
    if (color[node.id]) continue;
    const stack = [{ id: node.id, next: 0 }];
    color[node.id] = 1;
    while (stack.length) {
      const frame = stack[stack.length - 1];
      const field = nodes[frame.id].fields[frame.next++];
      if (!field) { color[frame.id] = 2; stack.pop(); continue; }
      if (field.target === undefined) continue;
      if (color[field.target] === 1) { field.cycle = true; cycles++; }
      else if (!color[field.target]) { color[field.target] = 1; stack.push({ id: field.target, next: 0 }); }
    }
  }
  for (const node of nodes) node.incoming = [...new Set(node.incoming)];
  return { nodes, roots, issues, edges, cycles };
}
