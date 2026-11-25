import type { HBCXrefs } from "./hermes.ts";
import type { Item, Section } from "./types.ts";

export function index(functions: Item[], strings: Item[], refs: HBCXrefs) {
  const functionsById = new Map(functions.map((item) => [item.id, item]));
  const outgoing = new Map<string, { section: Section; item: Item }[]>();
  for (const [section, items, values] of [["functions", functions, refs.functions], ["strings", strings, refs.strings]] as const) {
    const byId = new Map(items.map((item) => [item.id, item]));
    for (const [target, sources] of Object.entries(values)) {
      const item = byId.get(target);
      if (!item) continue;
      for (const source of new Set(sources)) {
        const id = String(source);
        const links = outgoing.get(id) ?? [];
        links.push({ section, item });
        outgoing.set(id, links);
      }
    }
  }
  return {
    uses: (item: Item) => outgoing.get(item.id) ?? [],
    references: (item: Item, section: Section) => [...new Set(refs[section === "strings" ? "strings" : "functions"][item.id] ?? [])]
      .map((id) => functionsById.get(String(id))).filter((item): item is Item => !!item),
  };
}
