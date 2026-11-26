import ObjC from "frida-objc-bridge";
import { copyProtocols, resolveMethod } from "../bridge/runtime.js";
import type { ClassNode, Hierarchy, ClassMethod } from "../../common/hierarchy.js";

export function inspect(name: string, protocols = false): { node: ClassNode; partial: boolean } {
  if (!ObjC.available) throw new Error("Objective-C runtime unavailable");
  if (typeof name !== "string" || !name || name.length > 1024) throw new Error("Enter an exact class name");
  const cls = ObjC.classes[name];
  if (!cls) throw new Error(`Class not found: ${name}`);
  const contracts = protocols ? copyProtocols(cls) : [];
  return {
    node: { id: name, name, kind: "class", owner: cls.$moduleName, parent: cls.$superClass?.$className, contracts: contracts.slice(0, 128) },
    partial: contracts.length > 128,
  };
}

export function capture(filter = ""): Hierarchy {
  if (!ObjC.available) throw new Error("Objective-C runtime unavailable");
  const names = Object.keys(ObjC.classes);
  const nodes = new Map<string, ClassNode>(), matches: string[] = [], issues: string[] = [];
  const deadline = Date.now() + 500;
  let partial = false;
  const add = (name: string, depth = 0): string | undefined => {
    if (nodes.has(name)) return name;
    if (depth > 64 || nodes.size >= 4000 || Date.now() > deadline) { partial = true; return; }
    const cls = ObjC.classes[name];
    if (!cls) return;
    const node: ClassNode = { id: name, name, kind: "class", owner: cls.$moduleName, contracts: [] };
    nodes.set(name, node);
    if (cls.$superClass) node.parent = add(cls.$superClass.$className, depth + 1);
    for (const protocol of copyProtocols(cls).slice(0, 128)) {
      const id = `protocol:${protocol}`;
      if (nodes.size >= 4000) { partial = true; break; }
      nodes.set(id, { id, name: protocol, kind: "protocol", owner: "", contracts: [] });
      node.contracts.push(id);
    }
    return name;
  };
  const query = filter.toLowerCase().slice(0, 256);
  for (const name of names) {
    if (!name.toLowerCase().includes(query)) continue;
    if (matches.length >= 1500 || Date.now() > deadline) { partial = true; break; }
    try { const id = add(name); if (id) matches.push(id); }
    catch (error) { if (issues.length < 10) issues.push(`${name}: ${error}`); partial = true; }
  }
  return { capturedAt: Date.now(), nodes: [...nodes.values()], matches, partial, issues };
}

export function methods(id: string): ClassMethod[] {
  const cls = ObjC.classes[id];
  if (!cls) throw new Error("Class is no longer available");
  const inherited = new Set(cls.$superClass?.$methods ?? []);
  return cls.$ownMethods.slice(0, 2000).map((name) => {
    const method = resolveMethod(cls, name);
    return { name, signature: method.types, address: method.imp, overrides: inherited.has(name) };
  });
}
