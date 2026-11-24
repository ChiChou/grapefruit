import ObjC from "frida-objc-bridge";
import { list, start, stop } from "./pins.js";

function scope<T>(action: () => T): T {
  if (!ObjC.available || !ObjC.classes.NSAutoreleasePool) return action();
  const pool = ObjC.classes.NSAutoreleasePool.alloc().init();
  try { return action(); } finally { pool.release(); }
}

rpc.exports = {
  list: () => scope(list),
  start: (name: string) => scope(() => start(name)),
  stop: (name: string) => scope(() => stop(name)),
};
