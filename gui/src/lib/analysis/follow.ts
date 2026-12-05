import { documents, key } from "./model.ts";
import type { Location, State } from "./types.ts";

export const viewKey = (tab: Location) => tab.section === "functions" ? `functions:${tab.mode ?? "disassembly"}` : key(tab);

export function follow(state: State): State {
  const cursor = state.history.slice(0, state.cursor + 1).reverse().find((entry) => entry.section === "functions");
  const tabs = new Map<string, Location>();
  for (const tab of documents(state)) {
    const next = tab.section === "functions" && cursor ? { ...tab, item: cursor.item } : tab;
    tabs.set(viewKey(next), next);
  }
  return { ...state, tabs: [...tabs.values()] };
}
