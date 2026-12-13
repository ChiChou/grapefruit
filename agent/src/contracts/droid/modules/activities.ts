import type { IntentOptions } from "../lib/intent.js";
export type { IntentOptions };
export interface ActivityEntry {
  name: string;
  exported: boolean;
  permission: string | null;
  targetActivity: string | null;
}
export declare function list(): ActivityEntry[];
export declare function start(options: IntentOptions): void;
