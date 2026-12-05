export interface Symbol {
  name: string;
  raw_type?: number;
  address: string;
  size?: number;
  library?: string;
  addend?: number;
  type?: string | number;
}
export interface Region {
  name: string;
  address: string;
  size: number;
  offset: number;
  file_size: number;
  permissions: string;
  segment?: string;
  flags?: number;
  type?: string;
  alignment?: number;
}
export interface Image {
  info: { format: "ELF" | "Mach-O"; arch: string; entry: string; base: string; pie: boolean; nx: boolean; slice_offset?: number; cpu_subtype?: number; file_type?: string; flags?: number; abi?: string; class?: string; endian?: string };
  sections: Region[];
  segments: Region[];
  functions: Symbol[];
  symbols: Symbol[];
  imports: Symbol[];
  exports: Symbol[];
  libraries: string[];
  relocations: Symbol[];
  notes?: { description: number[] }[];
  dynamic?: { tag: string; value: number; path?: string }[];
  commands?: { type: string; offset: number; size: number; fields?: Record<string, unknown> }[];
}
