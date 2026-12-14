import type { ProcessInfo } from "../contracts/common/info.js";
export type { ProcessInfo };

export function processInfo(): ProcessInfo {
  const { platform, arch, pointerSize, pageSize } = Process;
  return { platform, arch, pointerSize, pageSize };
}
