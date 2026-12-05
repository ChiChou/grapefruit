import checksec, { type MachOResult } from "./macho.js";

export { securityConfig, type SecurityConfig } from "./secconfig.js";
export type MachOModuleResult = (MachOResult | { error: string }) & {
  name: string;
  path: string;
  isMain: boolean;
};

export function all(): MachOModuleResult[] {
  const main = Process.mainModule;
  return Process.enumerateModules()
    .filter(
      (mod) => mod.base.equals(main.base) || mod.path.startsWith("/private/var/"),
    )
    .map((mod) => {
      const identity = { name: mod.name, path: mod.path, isMain: mod.base.equals(main.base) };
      try { return { ...identity, ...checksec(mod) }; }
      catch (error) { return { ...identity, error: String(error) }; }
    });
}

export function single(name: string): MachOResult | undefined {
  const mod = Process.enumerateModules().find((mod) => mod.name === name);
  return mod ? checksec(mod) : undefined;
}

export function main() {
  return checksec(Process.mainModule);
}
