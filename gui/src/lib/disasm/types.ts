export interface Op {
  address: string;
  bytes: string;
  text: string;
  target: string | null;
  conditional: boolean;
  flow: string;
  refs?: Xref[];
  load?: { address: string; size: number } | null;
}
export interface Xref { from: string; to: string; kind: "call" | "jump" | "data"; name?: string; text?: string }
export interface Analysis { ops: Op[]; xrefs: Xref[]; truncated: boolean }
export interface Annotation { name: string; comment: string }
export interface Input { mode: "analyze" | "linear" | "starts" | "image" | "headers"; data: ArrayBuffer; address: string; pointers?: Record<string, string> }

export interface Region { name: string; address: string; size: string; offset: number; file_size: number }
export interface Headers { format: string; base: string; identity: string | null; segments: Region[]; sections: Region[]; functions?: { offset: number; size: number } | null }

export interface Bounds { start: string; end: string; name: string }

export interface SymbolEntry { offset: string; name: string; size: number; kind: string }

export interface LineComment { line: number; source: string; text: string; end?: number; replace?: boolean }
