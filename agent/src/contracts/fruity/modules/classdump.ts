import type { ClassTree } from "../../common/class-tree.js";
import type { Ivar, Property } from "../bridge/runtime.js";
export type { Ivar, Property };
export interface Method {
  name: string;
  impl: string;
  types: string;
}
export interface ClassDetail {
  name: string;
  protocols: string[];
  methods: Method[];
  ownMethods: string[];
  proto: string[];
  ivars: Ivar[];
  module: string;
  properties: Record<string, Property>;
}
export interface ClassSummary {
  name: string;
  displayName: string;
  swift: boolean;
}
export interface ProtocolSummary {
  name: string;
  displayName: string;
  swift: boolean;
}
export interface ProtocolMethod {
  name: string;
  types: string;
  required: boolean;
  instance: boolean;
}
export interface ProtocolDetail extends ProtocolSummary {
  methods: ProtocolMethod[];
  properties: string[];
  protocols: string[];
  conformers: ClassSummary[];
}
export declare function classesForModule(path: string): string[];
export declare function entriesForModule(path: string): ClassSummary[];
export declare function list(scope: string): string[];
export declare function entries(scope: string | string[]): ClassSummary[];
export declare function protocols(scope: string | string[]): ProtocolSummary[];
export declare function protocolsForModule(path: string): ProtocolSummary[];
export declare function inspectProtocol(name: string): ProtocolDetail;
export declare function inheritance(): ClassTree;
export declare function inspect(name: string): ClassDetail;
