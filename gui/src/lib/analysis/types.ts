import type { Image } from "../lief/types";
import type { Op } from "../disasm/types";
import type { HBCFunction, HBCString } from "./hermes";
export type Kind = "native" | "hermes" | "flutter" | "archive" | "hex";
export type Section = "checksec" | "overview" | "functions" | "strings" | "types" | "imports" | "exports" | "sections" | "contents" | "bytes" | "findings" | "xrefs" | "components" | "symbols" | "segments" | "relocations" | "libraries" | "commands" | "pool" | "modules";
export type Mode = "disassembly" | "decompiled" | "graph";

export interface Session {
  device: string;
  pid: number;
  identifier?: string;
  platform: "fruity" | "droid";
  mode: "app" | "daemon";
  target: string;
  label: string;
}

export interface Source {
  type: "local" | "session" | "archive";
  path?: string;
  session?: Session;
  capture?: number;
  entry?: string;
  parent?: string;
}

export interface File {
  saved?: boolean;
  edited?: boolean;
  revision?: number;
  id: string;
  name: string;
  data: ArrayBuffer;
  kind: Kind;
  addedAt: number;
  source: Source;
}

export type Metadata = Omit<File, "data"> & { size: number };

export interface Item {
  directory?: boolean;
  id: string;
  name: string;
  address?: number;
  size?: number;
  detail?: string;
  members?: Item[];
  flags?: number;
  classInfo?: { superclass: string; fields: { name: string; type: string; flags: number }[] };
  properties?: Record<string, string | number>;
  fields?: { name: string; offset: number; source: string }[];
  links?: { label: string; location: Location }[];
}

export interface Location {
  section: Section;
  item?: string;
  mode?: Mode;
}

export interface State {
  pane?: "catalog" | "map" | "overview" | null;
  offset?: number;
  bytes?: boolean;
  minimap?: boolean;
  names?: Record<string, string>;
  comments?: Record<string, string>;
  kind?: Kind;
  mode?: Mode;
  section?: Section;
  tabs?: Location[];
  history: Location[];
  cursor: number;
  bookmarks: Location[];
}

export interface Graph {
  nodes: { id: string; label: string; lines: string[] }[];
  edges: { from: string; to: string; type?: "true" | "false" | "unconditional" }[];
}

export interface Analysis {
  restricted?: string;
  image?: Image;
  strings?: Promise<ArrayBuffer>;
  bytecode?: boolean;
  rename?(item: Item, name: string): Promise<void>;
  hermes?: { functions: HBCFunction[]; strings: HBCString[] };
  language?: "c" | "java" | "javascript";
  info: Record<string, unknown>;
  lists: Partial<Record<Section, Item[]>>;
  hydrate?: () => Promise<Partial<Record<Section, Item[]>>>;
  disassemble(item: Item, options?: { bytes?: boolean }): Promise<string>;
  instructions?: (item: Item) => Promise<Op[]>;
  linear?: {
    read(address: string, size: number, signal: AbortSignal): Promise<ArrayBuffer>;
    decode(address: string, data: ArrayBuffer, signal: AbortSignal): Promise<Op[]>;
    symbol(address: string): string | undefined;
  };
  decompile?: (item: Item, signal: AbortSignal) => Promise<string>;
  graph?: (item: Item) => Promise<Graph | null>;
  referenceKey?: string;
  references?(item: Item, section: Section): Promise<Item[]>;
  uses?: (item: Item) => { section: Section; item: Item }[] | Promise<{ section: Section; item: Item }[]>;
  export?: (mode: "disassembly" | "decompiled") => Promise<string>;
  extract?: (item: Item) => Promise<ArrayBuffer>;
  dispose(): void;
}
