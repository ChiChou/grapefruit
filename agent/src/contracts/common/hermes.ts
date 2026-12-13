export type RNArch = "legacy" | "bridgeless";
export interface RNInstance {
  className: string;
  arch: RNArch;
  handle: string;
}
