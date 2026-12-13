type ModuleSymbolType = "unknown" | "section" | "undefined" | "absolute" |
  "prebound-undefined" | "indirect" | "object" | "function" | "file" | "common" | "tls";

interface ApiResolverMatch {
  name: string;
  address: string;
  size?: number;
}

export interface ModuleInfo {
  main?: boolean;
  name: string;
  size: number;
  version: string | null;
  path: string;
  base: string;
}
export declare function modules(): ModuleInfo[];
export declare function resolve(type: "objc" | "module", query: string): ApiResolverMatch[];
export declare function strings(path: string): string[];
export interface Symbol {
  name: string;
  addr: string;
  demangled: string | null;
}
type SymbolType = "f" | "v";
export interface Imported extends Symbol {
  type?: SymbolType;
}
export interface Exported extends Symbol {
  type?: SymbolType;
}
export declare function imports(path: string, belongs: string): Imported[];
export declare function dependencies(path: string): string[];
export interface Section {
  name: string;
  addr: string;
  size: number;
}
export declare function sections(path: string): Section[];
export declare function symbolicate(p: string): {
  file: string | null;
  line: number | null;
  mod: string | null;
};
export declare function symbols(path: string): Symbol[];
export declare function exports(path: string): Exported[];
export interface ImportGroup {
  module: string;
  imports: Imported[];
}
export declare function importsGrouped(path: string): ImportGroup[];
export interface LayoutSection extends Section {
  id: string;
  segment?: string;
  offset?: string;
  fileSize: number;
  protection: string;
}
export declare function layout(path: string): {
  capturedAt: number;
  path: string;
  base: string;
  size: number;
  segments: import("./binary-layout.js").Segment[];
  sections: LayoutSection[];
  partial: boolean;
  issues: string[];
};
export declare function points(path: string, address: string, size: number): {
  items: {
    name: string;
    address: string;
    type: ModuleSymbolType;
  }[];
  total: number;
};
export interface LinkCapture {
  path: string;
  name: string;
  capturedAt: number;
  dependencies: {
    name: string;
    type: string;
    path?: string;
  }[];
  imports: {
    name: string;
    declared?: string;
    provider?: string;
    address?: string;
    type: string;
  }[];
  partial: boolean;
  issues: string[];
}
export declare function links(path: string): LinkCapture;
export declare function functions(path: string): {
  address: string;
  size: number;
  name: string;
}[];
export declare function index(path: string): {
  address: string;
  size: number;
  name: string;
  kind: ModuleSymbolType;
}[];
