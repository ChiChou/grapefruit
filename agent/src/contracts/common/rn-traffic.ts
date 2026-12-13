export type TrafficAction = "read" | "start" | "stop";
export interface TrafficRecord {
  id: number;
  capturedAt: number;
  channel: string;
  method: string;
  direction: "js" | "native";
  args: unknown;
}
export interface Traffic {
  available: boolean;
  active: boolean;
  expires: number;
  dropped: number;
  items: TrafficRecord[];
  reason?: string;
}
