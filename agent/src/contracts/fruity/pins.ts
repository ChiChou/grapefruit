import type { PinRule } from "../common/pins.js";
export declare const tree: () => import("../common/pins.js").PinNode[], branch: (id: string) => import("../common/pins.js").PinNode, refresh: () => import("../common/pins.js").PinNode[], list: () => import("../common/pins.js").PinInfo[], set: (id: string, enabled: boolean) => import("../common/pins.js").PinChange, apply: (changes: {
  id: string;
  enabled: boolean;
}[]) => import("../common/pins.js").PinChange, enable: (id: string, enabled: boolean) => import("../common/pins.js").PinChange, active: (id: string) => boolean, available: (id: string) => boolean, start: (id: string) => void, stop: (id: string) => void;
export declare function snapshot(): PinRule[];
export declare function restore(rules: PinRule[]): void;
