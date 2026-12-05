import type { Kind, Location, State } from "./types.ts";

export function detect(name: string, data: ArrayBuffer): Kind {
  const bytes = new Uint8Array(data);
  if ([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f].every((b, i) => bytes[i] === b)) return "hermes";
  if (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 3 && bytes[3] === 4) return "archive";
  const base = name.split("/").pop()?.toLowerCase();
  if (base === "libapp.so" || base === "app" || base?.endsWith(".aot")) return "flutter";
  if (/\.(hbc|jsbundle)$/i.test(name)) return "hermes";
  const magic = bytes.length >= 4 ? new DataView(data).getUint32(0) : 0;
  if ([0x7f454c46, 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca, 0x6465780a].includes(magic) || /\.(?:elf|so(?:\.\d+)*|dylib|dex|o|exe|dll)$/i.test(name)) return "native";
  return "hex";
}

export function initial(): State {
  return { history: [{ section: "overview" }], cursor: 0, bookmarks: [], tabs: [] };
}

export function key(location: Location) {
  if (location.section === "bytes") return "bytes";
  if (location.section !== "functions") return `${location.section}:${location.item ?? ""}`;
  const mode = location.mode === "decompiled" || location.mode === "graph" ? location.mode : "disassembly";
  return mode === "disassembly" ? "functions:disassembly" : `functions:${location.item ?? ""}:${mode}`;
}

function normalize(location: Location): Location {
  if (location.section !== "functions") return location;
  const mode = location.mode === "decompiled" || location.mode === "graph" ? location.mode : "disassembly";
  return location.mode === mode ? location : { ...location, mode };
}

export function documents(state: State): Location[] {
  const tabs = new Map((state.tabs ?? []).filter((tab) => tab.section !== "overview" || tab.item !== undefined).map(normalize).map((item) => [key(item), item]));
  const current = state.history[state.cursor] ? normalize(state.history[state.cursor]) : undefined;
  if (current && (current.item !== undefined || ["checksec", "bytes", "components", "sections", "strings", "imports", "exports", "findings"].includes(current.section))) tabs.set(key(current), current);
  return [...tabs.values()];
}

export function same(a: Location, b: Location) {
  return a.section === b.section && a.item === b.item && a.mode === b.mode;
}

export function visit(state: State, location: Location): State {
  if (location.section === "functions") location = normalize({ ...location, mode: location.mode ?? state.mode });
  if (same(state.history[state.cursor], location)) return { ...state, tabs: documents(state) };
  const history = [...state.history.slice(0, state.cursor + 1), location].slice(-100);
  const table = location.item === undefined && ["checksec", "sections", "strings", "imports", "exports", "findings"].includes(location.section);
  const next = { ...state, tabs: documents(state), section: location.section === "overview" || location.section === "bytes" || table ? state.section : location.section, mode: location.section === "functions" ? location.mode : state.mode, history, cursor: history.length - 1 };
  return { ...next, tabs: documents(next) };
}

export function reuse(state: State, location: Location): State {
  const active = state.history[state.cursor];
  const next = visit(state, location);
  if (!active || key(active) === key(location)) return next;
  return { ...next, tabs: documents(next).filter((tab) => key(tab) !== key(active)) };
}

export function dismiss(state: State, location: Location): State {
  if (location.section === "overview" && !location.item) return state;
  const opened = documents(state);
  const index = opened.findIndex((tab) => key(tab) === key(location));
  const tabs = opened.filter((tab) => key(tab) !== key(location));
  const active = state.history[state.cursor];
  if (!active || key(active) !== key(location)) return { ...state, tabs };
  return { ...visit({ ...state, tabs }, tabs[Math.max(0, index - 1)] ?? { section: "overview" }), tabs };
}

export function bookmark(state: State, location: Location): State {
  const exists = state.bookmarks.some((entry) => same(entry, location));
  return { ...state, bookmarks: exists ? state.bookmarks.filter((entry) => !same(entry, location)) : [...state.bookmarks, location] };
}

export function address(value: number) {
  return `0x${value.toString(16)}`;
}
