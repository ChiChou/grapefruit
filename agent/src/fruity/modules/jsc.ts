import { inspector, type Bytes, type Completion, type Value as ConsoleValue, type Properties as ConsoleProperties } from "../../common/console.js";
import ObjC from "frida-objc-bridge";
import {
  NSObject,
  StringLike,
  NSArray,
  NSDictionary,
  NSString,
} from "@/fruity/typings.js";

import * as Dictionary from "@/fruity/bridge/object.js";
import { iterateNSArray } from "@/fruity/bridge/nsarray.js";
import { getTracker } from "@/fruity/lib/weak.js";

interface JSContext extends NSObject {
  evaluateScript_(script: StringLike): NSObject;
  objectForKeyedSubscript_(key: StringLike): NSObject;
  isInspectable(): boolean;
  setInspectable_(value: boolean): void;
}

function supportsInspector() {
  return typeof ObjC.classes.JSContext?.["- isInspectable"] === "function";
}

export interface JSContextInfo {
  handle: string;
  description: string;
  inspectable?: boolean;
}

export function list(): JSContextInfo[] {
  const t = getTracker();
  const canInspect = supportsInspector();
  const results: JSContextInfo[] = [];
  for (const instance of ObjC.chooseSync(ObjC.classes.JSContext)) {
    const handle = instance.handle.toString();
    t.put(handle, instance);
    const ctx = instance as JSContext;
    const info: JSContextInfo = {
      handle,
      description: instance.toString(),
    };

    if (canInspect) {
      info.inspectable = ctx.isInspectable();
    }
    results.push(info);
  }
  return results;
}

export function setInspectable(handle: string, enabled: boolean): void {
  if (!supportsInspector()) {
    throw new Error("JSContext.inspectable requires iOS 16.4+");
  }
  const ctx = get(handle);
  ctx.setInspectable_(enabled);
}

function get(handle: string): JSContext {
  return getTracker().get(handle) as JSContext;
}

type BridgedClass = {
  type: "class";
  clazz: string;
};

type BridgedInstance = {
  type: "instance";
  clazz: string;
  handle: string;
  methods: { [name: string]: string }; // name -> signature
  properties: { [name: string]: string }; // name -> signature
};

type BridgedArray = {
  type: "array";
  size: number;
};

type BridgedDict = {
  type: "dict";
  keys: string[];
  size: number;
};

type BridgedValue =
  | null
  | boolean
  | number
  | string
  | BridgedClass
  | BridgedInstance
  | BridgedArray
  | BridgedDict;

function serialize(obj: NSObject | null): BridgedValue {
  if (!obj) return null;
  if (obj.isKindOfClass_(ObjC.classes.__NSCFBoolean)) return obj.boolValue();
  if (obj.isKindOfClass_(ObjC.classes.NSNumber))
    return parseFloat(obj.toString());
  if (obj.isKindOfClass_(ObjC.classes.NSString)) return obj.toString();
  if (obj.isKindOfClass_(ObjC.classes.NSArray))
    return {
      type: "array",
      size: obj.count(),
    };

  if (obj.isKindOfClass_(ObjC.classes.NSDictionary))
    return {
      type: "dict",
      keys: [...Dictionary.keys(obj as NSDictionary<NSObject, NSObject>)].map(
        (k) => `${k}`,
      ),
      size: obj.count(),
    };

  if ("isa" in obj.$ivars) {
    const { methods, properties } = findJSExport(obj);
    return {
      type: "instance",
      clazz: obj.$className,
      handle: obj.handle.toString(),
      methods,
      properties,
    };
  }

  return {
    type: "class",
    clazz: obj.$className,
  };
}

function findJSExport(obj: ObjC.Object) {
  for (const prot of Object.values(obj.$protocols)) {
    if ("JSExport" in prot.protocols) {
      const { methods, properties } = prot;

      return {
        methods: Object.fromEntries(
          Object.entries(methods).map(([name, desc]) => [name, desc.types]),
        ),
        properties: Object.fromEntries(
          Object.entries(properties).map(([name, prop]) => [name, prop["T"]]),
        ),
      };
    }
  }

  throw new Error(`${obj} does not confirm to JSExport`);
}

export type BridgedBlock = {
  type: "block";
  handle: string;
  invoke: string;
};

export type JsFunction = {
  type: "function";
  source: string;
};

export type FunctionLikeDump = BridgedBlock | JsFunction;
export type DumpValue = BridgedValue | FunctionLikeDump;

export function dump(handle: string) {
  const jsc = get(handle);
  const topKeys = jsc
    .evaluateScript_("Object.keys(this)")
    .toArray() as NSArray<NSString>;
  const funcClass = jsc.evaluateScript_("Function");

  const result = new Map<string, DumpValue>();
  for (const key of iterateNSArray<NSString>(topKeys)) {
    const val = jsc.objectForKeyedSubscript_(key);
    if (!val.isObject()) continue;
    const obj = val.toObject();
    if (val.isInstanceOf_(funcClass)) {
      if (obj.isKindOfClass_(ObjC.classes.NSBlock)) {
        let invoke: string;
        try {
          const p = obj.handle.add(Process.pointerSize * 2).readPointer();
          const { moduleName, name } = DebugSymbol.fromAddress(p);
          const fallback = name ?? `0x${p.toString(16)}`;
          invoke = moduleName ? `${moduleName}!${fallback}` : fallback;
        } catch {
          invoke = "<unreadable>";
        }

        result.set(`${key}`, {
          type: "block",
          handle: `${obj.handle}`,
          invoke,
        });
      } else {
        result.set(`${key}`, {
          type: "function",
          source: val.toString(),
        });
      }
      continue;
    }
    result.set(`${key}`, serialize(obj));
  }
  return Object.fromEntries(result);
}

export function run(handle: string, js: string) {
  const jsc = get(handle);
  const val = jsc.evaluateScript_(js);
  if (val.isUndefined() && jsc.exception()) return jsc.exception().toString();
  return val.toString();
}

const inspectors = new Map<string, ObjC.Object>();

function consoleFor(handle: string) {
  const ctx = get(handle);
  let helper = inspectors.get(handle);
  if (!helper) {
    helper = ctx.evaluateScript_(`(${inspector.toString()})()`);
    if (!helper || helper.isUndefined()) throw new Error("Could not initialize JavaScript inspector");
    helper.retain();
    inspectors.set(handle, helper);
    if (inspectors.size > 8) {
      const oldest = inspectors.keys().next().value!;
      inspectors.get(oldest)!.release(); inspectors.delete(oldest);
    }
  }
  return { ctx, helper };
}

function invoke(helper: ObjC.Object, op: string, input: unknown, extra: unknown = "") {
  const args = ObjC.classes.NSMutableArray.array();
  args.addObject_(ObjC.classes.NSString.stringWithString_(op));
  args.addObject_(input instanceof ObjC.Object ? input : ObjC.classes.NSString.stringWithString_(String(input)));
  args.addObject_(ObjC.classes.NSString.stringWithString_(String(extra)));
  const result = JSON.parse(helper.callWithArguments_(args).toString());
  if (result.error) throw new Error(result.error);
  return result;
}

export function evaluate(handle: string, code: string): { value: ConsoleValue; exception: boolean } {
  if (typeof code !== "string" || code.length > 100000) throw new Error("Expression exceeds 100,000 characters");
  const { ctx, helper } = consoleFor(handle);
  const previous = ctx.exception();
  ctx.setException_(NULL);
  try {
    const result = ctx.evaluateScript_(code);
    const exception = ctx.exception();
    ctx.setException_(NULL);
    return { ...invoke(helper, "capture", exception ?? result), exception: !!exception };
  } finally { ctx.setException_(previous ?? NULL); }
}

export function properties(handle: string, id: string, start = 0): ConsoleProperties {
  return invoke(consoleFor(handle).helper, "properties", id, start);
}
export function valueText(handle: string, id: string): { text: string; encoding: "json" } {
  return invoke(consoleFor(handle).helper, "text", id);
}
export function bytes(handle: string, id: string, start = 0): Bytes {
  return invoke(consoleFor(handle).helper, "bytes", id, start);
}
export function getter(handle: string, id: string, key: string, symbol = false): { value: ConsoleValue } {
  return invoke(consoleFor(handle).helper, "getter", id, JSON.stringify({ key, symbol }));
}
export function globals(handle: string): string[] {
  return invoke(consoleFor(handle).helper, "globals", "");
}
export function complete(handle: string, code: string): Completion {
  if (typeof code !== "string" || code.length > 100000) throw new Error("Expression exceeds 100,000 characters");
  return invoke(consoleFor(handle).helper, "complete", code);
}
export function clearValues(handle: string) {
  const helper = inspectors.get(handle);
  if (helper) { helper.release(); inspectors.delete(handle); }
}


Script.bindWeak(globalThis, () => {
  for (const helper of inspectors.values()) helper.release();
  inspectors.clear();
});
