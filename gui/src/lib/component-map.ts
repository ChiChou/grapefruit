import type { Archive, Node } from "./keyed-archive.ts";
import type { IntentOptions } from "@agent/droid/lib/intent";

export type Component = { name: string; kind: string; exported?: boolean; permission?: string | null; readPermission?: string | null; writePermission?: string | null; authority?: string; targetActivity?: string | null };
export type Entry = { name: string; kind: string; details: Record<string, string>; component?: Component; action?: string; categories?: string[] };
const attr = (element: Element, key: string) => element.getAttributeNS("http://schemas.android.com/apk/res/android", key) ?? element.getAttribute(key) ?? undefined;
const bool = (value?: string) => value === "true" || value === "0xFFFFFFFF" ? true : value === "false" || value === "0x00000000" ? false : undefined;

export function parse(xml: string, runtime: Component[]) {
  if (xml.length > 4 * 1024 * 1024 || /<!DOCTYPE|<!ENTITY/i.test(xml)) throw new Error("Manifest exceeds inspection limits or contains a document type.");
  const doc = xml ? new DOMParser().parseFromString(xml, "text/xml") : null;
  if (doc?.querySelector("parsererror")) throw new Error("Invalid manifest XML");
  const pkg = doc?.documentElement.getAttribute("package") ?? "";
  const full = (name: string) => name.startsWith(".") ? pkg + name : !name.includes(".") && pkg ? `${pkg}.${name}` : name;
  const declarations = [...(doc?.querySelectorAll("application > activity, application > activity-alias, application > service, application > receiver, application > provider") ?? [])];
  if (declarations.length > 5000 || runtime.length > 5000) throw new Error("Component count exceeds 5,000.");
  const entries: Entry[] = [];
  const nodes: Node[] = [];
  const shared = new Map<string, number>();
  const add = (entry: Entry) => {
    if (nodes.length >= 10000) throw new Error("Component map exceeds 10,000 nodes.");
    const id = nodes.length;
    entries.push(entry);
    nodes.push({ id, type: entry.name.split(".").at(-1) || entry.name, summary: entry.kind, fields: [], incoming: [] });
    return id;
  };
  const link = (from: number, name: string, to: number) => { nodes[from].fields.push({ name, value: "", target: to }); nodes[to].incoming.push(from); };
  const leaf = (from: number, relation: string, kind: string, name: string) => {
    const key = `${kind}:${name}`;
    let id = shared.get(key);
    if (id === undefined) { id = add({ name, kind, details: {} }); shared.set(key, id); }
    link(from, relation, id);
  };
  const byName = new Map(runtime.map((component) => [component.name, component]));
  const elements = new Map(declarations.map((element) => [full(attr(element, "name") ?? ""), element]));
  const components = new Map<string, number>();
  for (const name of new Set([...elements.keys(), ...byName.keys()])) {
    const element = elements.get(name), effective = byName.get(name);
    const declared = element ? bool(attr(element, "exported")) : undefined;
    const component: Component = { name, kind: effective?.kind ?? element?.tagName ?? "component", exported: effective?.exported ?? declared, permission: effective ? effective.permission : element ? attr(element, "permission") ?? attr(element.parentElement!, "permission") : undefined,
      readPermission: effective?.readPermission, writePermission: effective?.writePermission, authority: effective?.authority ?? (element ? attr(element, "authorities") : undefined), targetActivity: effective?.targetActivity ?? (element ? attr(element, "targetActivity") : undefined) };
    const details: Record<string, string> = { Exported: component.exported === undefined ? "Unknown" : String(component.exported), Source: effective ? "PackageManager + manifest declarations" : "Manifest declaration only" };
    if (declared !== undefined) details["Declared exported"] = String(declared);
    if (element && attr(element, "enabled") !== undefined) details["Declared enabled"] = attr(element, "enabled")!;
    for (const [key, value] of Object.entries(component)) if (value !== undefined && value !== null && !["name", "kind", "exported"].includes(key)) details[key] = String(value);
    const id = add({ name, kind: component.kind, details, component });
    components.set(name, id);
  }
  for (const [name, id] of components) {
    const component = entries[id].component!, element = elements.get(name);
    for (const key of ["permission", "readPermission", "writePermission"] as const) if (component[key]) leaf(id, key, "Permission", component[key]!);
    for (const authority of component.authority?.split(";") ?? []) if (authority) leaf(id, "authority", "Authority", authority);
    const alias = component.targetActivity ? components.get(full(component.targetActivity)) : undefined;
    if (alias !== undefined) link(id, "alias target", alias);
    let count = 0;
    for (const filter of element?.querySelectorAll(":scope > intent-filter") ?? []) {
      const actions = [...filter.querySelectorAll(":scope > action")].map((action) => attr(action, "name")).filter((name): name is string => !!name);
      const categories = [...filter.querySelectorAll(":scope > category")].map((category) => attr(category, "name")).filter((name): name is string => !!name);
      const filterId = add({ name: `Filter ${++count}`, kind: "Intent filter", details: { Component: name }, component, action: actions[0], categories });
      link(id, "declares", filterId);
      for (const action of actions) leaf(filterId, "action", "Action", action);
      for (const category of categories) leaf(filterId, "category", "Category", category);
      for (const data of filter.querySelectorAll(":scope > data")) {
        const details = Object.fromEntries([...data.attributes].map((attribute) => [attribute.localName, attribute.value]));
        const dataId = add({ name: Object.values(details).join(" / "), kind: "Data constraints", details });
        link(filterId, "data declaration", dataId);
      }
    }
  }
  const graph: Archive = { nodes, roots: [], issues: [], cycles: 0, edges: nodes.reduce((n, node) => n + node.fields.length, 0) };
  return { graph, entries };
}

export function intent(text: string): IntentOptions {
  const value = JSON.parse(text);
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Intent must be an object.");
  const known = ["component", "action", "data", "mimeType", "categories", "extras", "flags"];
  for (const key of Object.keys(value)) if (!known.includes(key)) throw new Error(`Unknown intent field: ${key}`);
  for (const key of ["component", "action", "data", "mimeType"]) if (value[key] !== undefined && typeof value[key] !== "string") throw new Error(`${key} must be text.`);
  if (value.categories !== undefined && (!Array.isArray(value.categories) || value.categories.some((item: unknown) => typeof item !== "string"))) throw new Error("Categories must be an array of strings.");
  if (value.flags !== undefined && (!Number.isInteger(value.flags) || value.flags < -2147483648 || value.flags > 2147483647)) throw new Error("Flags must be a signed 32-bit integer.");
  if (value.extras !== undefined) {
    if (!value.extras || typeof value.extras !== "object" || Array.isArray(value.extras)) throw new Error("Extras must be an object.");
    for (const item of Object.values(value.extras)) if (!["string", "boolean"].includes(typeof item) && !(typeof item === "number" && Number.isInteger(item) && item >= -2147483648 && item <= 2147483647)) throw new Error("Extras support text, booleans and signed 32-bit integers.");
  }
  return value;
}
