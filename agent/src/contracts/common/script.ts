import type { Bytes, Completion, Properties, Value } from "./console.js";
export declare function evaluate(source: string, name?: string): {
  value: Value;
  exception: boolean;
};
export declare function properties(id: string, start?: number): Properties;
export declare function getter(id: string, key: string, symbol: boolean): {
  value: Value;
};
export declare function valueText(id: string): {
  text: string;
  encoding: "json";
};
export declare function bytes(id: string, start?: number): Bytes;
export declare function complete(code: string): Completion;
export declare function clearValues(): void;
