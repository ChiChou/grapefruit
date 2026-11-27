import checksec, { type ELFResult } from "./elf.js";

export type ELFModuleResult = { name: string; path: string } &
  (ELFResult | { error: string });

export function all(): ELFModuleResult[] {
  return Process.enumerateModules()
    .filter(
      (mod) =>
        mod.path.startsWith("/data/app") &&
        !mod.path.endsWith(".odex") &&
        !mod.path.endsWith(".oat"),
    )
    .map((mod) => {
      const identity = { name: mod.name, path: mod.path };
      try {
        return { ...identity, ...checksec(mod) };
      } catch (error) {
        return { ...identity, error: error instanceof Error ? error.message : String(error) };
      }
    });
}

export function single(name: string): ELFResult | undefined {
  const mod = Process.enumerateModules().find((mod) => mod.name === name);
  return mod ? checksec(mod) : undefined;
}
