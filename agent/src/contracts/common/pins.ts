export interface PinInfo {
  id: string;
  active: boolean;
  available: boolean;
}
export type PinRule = {
  type: "builtin";
  id: string;
} | {
  type: "objc";
  cls: string;
  sel: string;
} | {
  type: "native";
  module: string | null;
  name: string;
  sig?: {
    args: string[];
    returns: string;
  };
};
export interface PinNode extends PinInfo {
  branch?: boolean;
  loaded?: boolean;
  paused?: boolean;
  label?: string;
  capture?: boolean;
  state: "off" | "on" | "mixed";
  count: number;
  activeCount: number;
  children?: PinNode[];
}
export interface PinChange {
  changed: string[];
  skipped: string[];
  errors: {
    id: string;
    message: string;
  }[];
}

export declare function tree(): PinNode[];
export declare function branch(id: string): PinNode;
export declare function refresh(): PinNode[];
export declare function list(): PinInfo[];
export declare function set(id: string, enabled: boolean): PinChange;
export declare function apply(changes: { id: string; enabled: boolean }[]): PinChange;
export declare function enable(id: string, enabled: boolean): PinChange;
export declare function active(id: string): boolean;
export declare function available(id: string): boolean;
export declare function start(id: string): void;
export declare function stop(id: string): void;
export declare function snapshot(): PinRule[];
export declare function restore(rules: PinRule[]): void;
