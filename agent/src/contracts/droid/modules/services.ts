import type { IntentOptions } from "../lib/intent.js";
export type { IntentOptions };
export interface ServiceEntry {
  name: string;
  exported: boolean;
  permission: string | null;
}
export declare function list(): ServiceEntry[];
export declare function start(options: IntentOptions): void;
export declare function stop(options: IntentOptions): boolean;
