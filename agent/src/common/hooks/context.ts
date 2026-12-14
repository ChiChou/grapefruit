export type * from "../../contracts/common/hooks/context.js";

export function bt(ctx: CpuContext): string[] {
  return Thread.backtrace(ctx, Backtracer.ACCURATE).map((addr) => {
    const { moduleName, name } = DebugSymbol.fromAddress(addr);
    return `${moduleName}!${name} (${addr})`;
  });
}
