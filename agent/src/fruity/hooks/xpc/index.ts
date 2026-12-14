import ObjC from "frida-objc-bridge";

import { hookXPC } from "./libxpc.js";
import { hookNSXPC } from "./nsxpc.js";
export type * from "../../../contracts/fruity/hooks/xpc/index.js";

let running = false;
const listeners: InvocationListener[] = [];

export function start(): void {
  if (running) return;
  if (!ObjC.available) return;

  console.log("start logging XPC/NSXPC traffic");
  running = true;

  listeners.push(...hookXPC(), ...hookNSXPC());
}

export function stop(): void {
  if (!running) return;
  running = false;
  for (const listener of listeners) {
    listener.detach();
  }
  listeners.length = 0;
}

export function status(): boolean {
  return running;
}

export function available(): boolean {
  return ObjC.available && Process.findModuleByName("libxpc.dylib") !== null;
}
