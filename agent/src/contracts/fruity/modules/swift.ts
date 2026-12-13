export type SwiftKind = "class" | "struct" | "enum" | "protocol";
export type SwiftABIType = "pointer" | "int" | "uint" | "int8" | "uint8" | "int16" | "uint16" | "int32" | "uint32" | "int64" | "uint64" | "bool";
export interface SwiftModule {
  name: string;
  path: string;
  count: number;
  classes: number;
  structs: number;
  enums: number;
  protocols: number;
  skipped: number;
  main: boolean;
}
export interface SwiftType {
  id: string;
  name: string;
  module: string;
  modulePath: string;
  kind: SwiftKind;
  generic: boolean;
  fieldCount: number;
  conformanceCount: number;
  methodCount: number;
  objcClass?: string;
  objcProtocol?: string;
}
export interface SwiftField {
  name: string;
  type?: string;
  mutable?: boolean;
}
export interface SwiftPrototype {
  args: SwiftABIType[];
  returns: SwiftABIType | "void";
  source: "signature";
}
export interface SwiftMethod {
  address: string;
  name: string;
  kind: string;
  prototype?: SwiftPrototype;
}
export interface SwiftDetail extends SwiftType {
  descriptor: string;
  fields: SwiftField[];
  conformances: string[];
  methods: SwiftMethod[];
  requirements?: number;
  classOnly?: boolean;
}
export interface SwiftHookPrototype {
  args: SwiftABIType[];
  returns: SwiftABIType | "void";
}
export declare function modules(): SwiftModule[];
export declare function types(modulePath: string): SwiftType[];
export declare function list(scope: string | string[]): SwiftType[];
export declare function inspect(typeId: string): SwiftDetail;
export declare function hook(address: string, symbol: string, sig: SwiftHookPrototype): void;
export declare function unhook(address: string): void;
export declare function hooked(): string[];
