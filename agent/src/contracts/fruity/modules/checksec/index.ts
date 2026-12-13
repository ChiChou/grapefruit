import type { MachOResult } from "./macho.js";
export { securityConfig, type SecurityConfig } from "./secconfig.js";
export type MachOModuleResult = (MachOResult | {
  error: string;
}) & {
  name: string;
  path: string;
  isMain: boolean;
};
export declare function all(): MachOModuleResult[];
export declare function single(name: string): MachOResult | undefined;
export declare function main(): import("../../../common/checksec/types.js").Result;
