import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
const hooks = new Map<string, Function>(), events: any[] = [];
let counter = 0;
const Java = {
  available: true, perform(fn: Function) { fn(); },
  use(name: string) {
    if (name === "io.flutter.plugin.common.MethodChannel") return {
      invokeMethod: { overload: (...args: string[]) => `invoke:${args.join(",")}` },
      setMethodCallHandler: { overload: () => "handler" },
    };
    if (name.includes("MethodChannel$") || name === "java.lang.String") return { $new: (value: unknown) => value };
    throw new Error("Optional channel unavailable in this test");
  },
  registerClass(definition: any) { return { $new(...args: unknown[]) { const instance: any = { $className: definition.name }; for (const name of Object.keys(definition.fields)) instance[name] = { value: null }; for (const [name, overloads] of Object.entries(definition.methods)) if (name !== "$init") instance[name] = (...args: unknown[]) => (overloads as any)[0].implementation.apply(instance, args); definition.methods.$init[0].implementation.apply(instance, args); return instance; } }; },
};
(globalThis as any).__flutterTest = { Java, hook(key: string, callback: Function) { hooks.set(key, callback); return { detach() { hooks.delete(key); } }; }, toJS: (value: unknown) => value, callId: () => `call-${++counter}` };
(globalThis as any).Process = { findModuleByName: () => ({}) };
(globalThis as any).send = (event: unknown) => events.push(event);
let source = readFileSync(new URL("../src/droid/hooks/flutter.ts", import.meta.url), "utf8");
source = source.replace(/^import .*;\n/gm, "");
const code = 'const { Java, hook, toJS, callId } = globalThis.__flutterTest;\n' + stripTypeScriptTypes(source) + "\n//# sourceURL=flutter-correlation.js";
const flutter = await import(`data:text/javascript;base64,${Buffer.from(code).toString("base64")}`);
test("Flutter Android callback proxies preserve results and correlate concurrent same-method calls", () => {
  const warn = console.warn; console.warn = () => {};
  try { flutter.start(); } finally { console.warn = warn; }
  const invoke = hooks.get("invoke:java.lang.String,java.lang.Object,io.flutter.plugin.common.MethodChannel$Result")!;
  assert.ok(invoke); assert.equal(hooks.has("invoke:java.lang.String,java.lang.Object"), false);
  const callbacks: any[] = [], forwarded: unknown[] = [];
  const delegate = { success(value: unknown) { forwarded.push(value); }, error(...args: unknown[]) { forwarded.push(args); }, notImplemented() { forwarded.push("missing"); } };
  function original(_method: unknown, _args: unknown, result: any) { callbacks.push(result); }
  const self = { name: { value: "fixture/channel" } };
  invoke(original, self, ["same", { value: 1 }, delegate]); invoke(original, self, ["same", { value: 2 }, delegate]);
  callbacks[1].success("second"); callbacks[0].error("failed", "first", { detail: 1 });
  assert.deepEqual(events.map((event) => [event.callId, event.phase, event.dir]), [["call-1","request","native"],["call-2","request","native"],["call-2","result","dart"],["call-1","result","dart"]]);
  assert.deepEqual(forwarded, ["second", ["failed", "first", { detail: 1 }]]);
  let handler: any;
  hooks.get("handler")!(function(value: unknown) { handler = value; }, self, [{ onMethodCall(_call: unknown, result: any) { result.success("incoming"); } }]);
  handler.onMethodCall({ method: { value: "tap" }, arguments: { value: null } }, delegate);
  assert.deepEqual(events.slice(-2).map((event) => [event.callId, event.phase, event.dir]), [["call-3","request","dart"],["call-3","result","native"]]);
  flutter.stop(); const count = events.length; callbacks[0].notImplemented(); assert.equal(events.length, count); assert.equal(forwarded.at(-1), "missing");
});

test("Flutter iOS result IDs handle fresh, reused, and ambiguous callbacks", async () => {
  const bindings = new Map<string, any>();
  const object = function(pointer: any) { return { key: pointer.toString() }; };
  const ObjC = { Object: object, getBoundData(obj: any) { return bindings.get(obj.key) ?? {}; }, bind(obj: any, data: any) { bindings.set(obj.key, data); }, unbind(obj: any) { bindings.delete(obj.key); } };
  (globalThis as any).__iosFlutter = { ObjC };
  let source = readFileSync(new URL("../src/fruity/hooks/flutter.ts", import.meta.url), "utf8").replace(/^import .*;\n/gm, "");
  source += '\nexport { bindResult, resultHook }; export function testing() { running = true; }';
  const code = 'const { ObjC } = globalThis.__iosFlutter; const toJS = value => value; const callId = () => "id";\n' + stripTypeScriptTypes(source) + '\n//# sourceURL=flutter-ios-correlation.js';
  const ios = await import(`data:text/javascript;base64,${Buffer.from(code).toString("base64")}`);
  ios.testing();
  const pointer = { toString: () => "0x1000" }, nil = { isNull: () => true };
  ios.bindResult(pointer, "channel", "call", "dart", "first");
  ios.resultHook.onEnter([pointer, nil]); assert.equal(events.at(-1).callId, "first"); assert.equal(bindings.size, 0);
  ios.bindResult(pointer, "channel", "call", "dart", "second");
  ios.resultHook.onEnter([pointer, nil]); assert.equal(events.at(-1).callId, "second");
  ios.bindResult(pointer, "channel", "call", "dart", "third");
  ios.bindResult(pointer, "channel", "call", "dart", "fourth");
  ios.resultHook.onEnter([pointer, nil]); assert.equal(events.at(-1).callId, undefined);
});
