import type { Kind, Location, State } from "./types.ts";

export function detect(name: string, data: ArrayBuffer): Kind {
  const bytes = new Uint8Array(data);
  if ([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f].every((b, i) => bytes[i] === b)) return "hermes";
  if (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 3 && bytes[3] === 4) return "archive";
  const base = name.split("/").pop()?.toLowerCase();
  if (base === "libapp.so" || base === "app" || base?.endsWith(".aot")) return "flutter";
  if (/\.(hbc|jsbundle)$/i.test(name)) return "hermes";
  return "native";
}

export function initial(): State {
  return { history: [{ section: "overview" }], cursor: 0, bookmarks: [] };
}

export function same(a: Location, b: Location) {
  return a.section === b.section && a.item === b.item && a.mode === b.mode;
}

export function visit(state: State, location: Location): State {
  if (location.section === "functions") location = { ...location, mode: location.mode ?? state.mode ?? "disassembly" };
  if (same(state.history[state.cursor], location)) return state;
  const history = [...state.history.slice(0, state.cursor + 1), location].slice(-100);
  return { ...state, mode: location.section === "functions" ? location.mode : state.mode, history, cursor: history.length - 1 };
}

export function bookmark(state: State, location: Location): State {
  const exists = state.bookmarks.some((entry) => same(entry, location));
  return { ...state, bookmarks: exists ? state.bookmarks.filter((entry) => !same(entry, location)) : [...state.bookmarks, location] };
}

export function address(value: number) {
  return `0x${value.toString(16)}`;
}
