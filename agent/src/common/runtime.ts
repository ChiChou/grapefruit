export type * from "../contracts/common/runtime.js";

export function libraries(pattern: RegExp) {
  return Process.enumerateModules()
    .filter((module) => pattern.test(module.name))
    .map(({ name, path, base, size }) => ({
      name,
      path,
      base: base.toString(),
      size,
    }));
}
