import type { IntentOptions } from "../lib/intent.js";
export type { IntentOptions as BroadcastOptions };
export interface ReceiverEntry {
  name: string;
  exported: boolean;
  permission: string | null;
}
export declare function list(): ReceiverEntry[];
export declare function send(options: IntentOptions): void;
