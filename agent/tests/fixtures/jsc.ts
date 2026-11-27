import ObjC from "frida-objc-bridge";
import * as jsc from "../../src/fruity/modules/jsc.js";
import { getTracker } from "../../src/fruity/lib/weak.js";

let context: ObjC.Object;
const api = {
  ping() { return true; },
  loadFramework() { Module.load("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore"); return true; },
  ...jsc,
  initialize() {
    Module.load("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore");
    context = ObjC.classes.JSContext.alloc().init();
    const handle = context.handle.toString();
    getTracker().put(handle, context);
    return handle;
  },
  dispose() {
    jsc.clearValues(context.handle.toString());
    context.release();
  },
};

rpc.exports = Object.fromEntries(Object.entries(api).map(([name, fn]) => [name, (...args: unknown[]) => {
  const pool = ObjC.classes.NSAutoreleasePool.alloc().init();
  try { return Reflect.apply(fn, undefined, args); }
  finally { pool.release(); }
}]));
