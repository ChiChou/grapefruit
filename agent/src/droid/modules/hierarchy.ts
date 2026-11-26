import Java from "frida-java-bridge";
import { perform } from "@/common/hooks/java.js";
import type { ClassNode, Hierarchy, ClassMethod } from "../../common/hierarchy.js";

function identity(cls: Java.Wrapper): string {
  const loader = cls.getClassLoader();
  const key = loader ? String(Java.use("java.lang.System").identityHashCode(loader)) : "boot";
  return `${key}:${cls.getName()}`;
}

export function capture(filter = "") {
  return perform((): Hierarchy => {
    const held = new Map<string, Java.Wrapper>();
    const nodes = new Map<string, ClassNode>(), matches: string[] = [], issues: string[] = [];
    const Class = Java.use("java.lang.Class"), query = filter.toLowerCase().slice(0, 256);
    const deadline = Date.now() + 500;
    let partial = false;
    const add = (cls: Java.Wrapper, depth = 0): string | undefined => {
      const id = identity(cls);
      if (nodes.has(id)) {
        if (!held.get(id)!.equals(cls)) throw new Error("Ambiguous loader identity");
        return id;
      }
      if (depth > 64 || nodes.size >= 4000 || Date.now() > deadline) { partial = true; return; }
      const node: ClassNode = { id, name: String(cls.getName()), kind: cls.isInterface() ? "interface" : "class", owner: `Loader ${id.slice(0, id.indexOf(":"))}`, contracts: [] };
      nodes.set(id, node);
      held.set(id, Java.retain(cls));
      const parent = cls.getSuperclass();
      if (parent) node.parent = add(parent, depth + 1);
      for (const iface of cls.getInterfaces()) { const ref = add(iface, depth + 1); if (ref) node.contracts.push(ref); }
      return id;
    };
    try { Java.enumerateLoadedClasses({
      onMatch(name, handle) {
        if (!name.toLowerCase().includes(query)) return;
        if (matches.length >= 1500 || Date.now() > deadline) { partial = true; return; }
        try { const id = add(Java.cast(handle, Class)); if (id) matches.push(id); }
        catch (error) { if (issues.length < 10) issues.push(`${name}: ${error}`); partial = true; }
      }, onComplete() {},
    }); } finally { for (const cls of held.values()) cls.$dispose(); }
    return { capturedAt: Date.now(), nodes: [...nodes.values()], matches, partial, issues };
  });
}

export function methods(id: string) {
  return perform((): ClassMethod[] => {
    const Class = Java.use("java.lang.Class");
    let target: Java.Wrapper | undefined, count = 0;
    try {
      Java.enumerateLoadedClasses({ onMatch(name, handle) {
        if (name !== id.slice(id.indexOf(":") + 1)) return;
        const cls = Java.cast(handle, Class);
        if (identity(cls) === id) { count++; if (!target) target = Java.retain(cls); }
      }, onComplete() {} });
      if (!target || count !== 1) throw new Error("Class missing or loader identity ambiguous; refresh the hierarchy");
      const key = (m: Java.Wrapper) => `${m.getName()}(${Array.from(m.getParameterTypes() as Java.Wrapper[], (p) => String(p.getName())).join(", ")})`;
      const inherited = new Set<string>();
      let parent = target.getSuperclass(), depth = 0;
      const Modifier = Java.use("java.lang.reflect.Modifier");
      while (parent && depth++ < 64) {
        for (const m of parent.getDeclaredMethods()) if (!Modifier.isPrivate(m.getModifiers()) && !Modifier.isStatic(m.getModifiers())) inherited.add(key(m));
        parent = parent.getSuperclass();
      }
      return Array.from(target.getDeclaredMethods() as Java.Wrapper[]).slice(0, 2000).map((m) => ({ name: String(m.getName()), signature: `${m.getReturnType().getName()} ${key(m)}`, overrides: !Modifier.isStatic(m.getModifiers()) && !Modifier.isPrivate(m.getModifiers()) && inherited.has(key(m)) }));
    } finally { target?.$dispose(); }
  });
}
