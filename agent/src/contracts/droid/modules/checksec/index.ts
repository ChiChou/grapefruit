import type { ELFResult } from "./elf.js";
export type ELFModuleResult = {
  name: string;
  path: string;
} & (ELFResult | {
  error: string;
});
export declare function all(): ELFModuleResult[];
export declare function single(name: string): ELFResult | undefined;
