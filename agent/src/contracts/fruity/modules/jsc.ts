import type { Bytes, Completion, Value as ConsoleValue, Properties as ConsoleProperties } from "../../common/console.js";
export interface JSContextInfo {
  handle: string;
  description: string;
  inspectable?: boolean;
}
export declare function list(): JSContextInfo[];
export declare function setInspectable(handle: string, enabled: boolean): void;
type BridgedClass = {
  type: "class";
  clazz: string;
};
type BridgedInstance = {
  type: "instance";
  clazz: string;
  handle: string;
  methods: {
    [name: string]: string;
  };
  properties: {
    [name: string]: string;
  };
};
type BridgedArray = {
  type: "array";
  size: number;
};
type BridgedDict = {
  type: "dict";
  keys: string[];
  size: number;
};
type BridgedValue = null | boolean | number | string | BridgedClass | BridgedInstance | BridgedArray | BridgedDict;
export type BridgedBlock = {
  type: "block";
  handle: string;
  invoke: string;
};
export type JsFunction = {
  type: "function";
  source: string;
};
export type FunctionLikeDump = BridgedBlock | JsFunction;
export type DumpValue = BridgedValue | FunctionLikeDump;
export declare function dump(handle: string): {
  [k: string]: DumpValue;
};
export declare function run(handle: string, js: string): any;
export declare function evaluate(handle: string, code: string): {
  value: ConsoleValue;
  exception: boolean;
};
export declare function properties(handle: string, id: string, start?: number): ConsoleProperties;
export declare function valueText(handle: string, id: string): {
  text: string;
  encoding: "json";
};
export declare function bytes(handle: string, id: string, start?: number): Bytes;
export declare function getter(handle: string, id: string, key: string, symbol?: boolean): {
  value: ConsoleValue;
};
export declare function globals(handle: string): string[];
export declare function complete(handle: string, code: string): Completion;
export declare function clearValues(handle: string): void;
