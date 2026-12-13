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
