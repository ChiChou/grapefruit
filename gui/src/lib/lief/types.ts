export interface Symbol {
  name: string;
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
  info: { format: "ELF" | "Mach-O"; arch: string; entry: string; base: string; pie: boolean; nx: boolean; slice_offset?: number; flags?: number; abi?: string; class?: string; endian?: string };
  sections: Region[];
  segments: Region[];
  functions: Symbol[];
  symbols: Symbol[];
  imports: Symbol[];
  exports: Symbol[];
  libraries: string[];
  relocations: Symbol[];
  commands?: { type: string; offset: number; size: number; fields?: Record<string, unknown> }[];
}
