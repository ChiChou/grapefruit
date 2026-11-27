interface Completion { items: string[]; prefix: string }

let globals: Promise<string[]> | undefined;

function globalNames() {
  globals ??= fetch("/api/d.ts/pack").then(async (response) => {
    if (!response.ok) throw new Error("Frida declarations are unavailable");
    const files = await response.json() as Record<string, string>;
    const names = new Set<string>();
    const pattern = /(?:^|\n)\s*declare\s+(?:abstract\s+)?(?:const|let|var|function|class|namespace)\s+([A-Za-z_$][\w$]*)/g;
    for (const source of Object.values(files)) {
      for (const match of source.matchAll(pattern)) names.add(match[1]);
    }
    return [...names].sort();
  }).catch(() => []);
  return globals;
}

export function fridaComplete(live?: (code: string) => Promise<Completion>) {
  const members = new Map<string, Promise<string[]>>();
  return async (code: string): Promise<Completion> => {
    const member = code.match(/(?:^|[^\w$])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\.([A-Za-z_$][\w$]*)?$/);
    if (member) {
      const base = member[1];
      const prefix = member[2] ?? "";
      if (!live) return { items: [], prefix };
      let names = members.get(base);
      if (!names) {
        names = live(`${base}.`).then((result) => result.items).catch(() => []);
        members.set(base, names);
      }
      return { items: (await names).filter((name) => name.startsWith(prefix) && name !== prefix), prefix };
    }
    const root = code.match(/([A-Za-z_$][\w$]*)$/);
    const prefix = root?.[1] ?? "";
    if (!prefix) return { items: [], prefix };
    return { items: (await globalNames()).filter((name) => name.startsWith(prefix) && name !== prefix).slice(0, 200), prefix };
  };
}
