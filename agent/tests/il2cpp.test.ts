import { test } from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";

const hooks = registerHooks({ resolve(specifier, context, next) {
  return specifier === "frida-il2cpp-bridge" ? { url: "data:text/javascript,export {};", shortCircuit: true } : next(specifier, context);
} });
const api = await import("../src/common/il2cpp.ts");
hooks.deregister();

test("Unity version override validates input before runtime initialization", () => {
  Object.assign(globalThis, { Il2Cpp: { $config: {} } });
  assert.throws(() => api.configure("latest"), /Unity version/);
  api.configure("6000.3.5f2");
  assert.equal((globalThis as any).Il2Cpp.$config.unityVersion, "6000.3.5f2");
});

test("IL2CPP snapshots are bounded and freed on errors; every call enters the runtime", async () => {
  let entries = 0, freed = 0, fail = false;
  const klass = { isAssignableFrom: () => { if (fail) throw new Error("stale"); return true; }, fields: [
    { name: "counter", type: { name: "System.Int64" }, isStatic: true, value: 9223372036854775807n },
    { name: "thread", type: { name: "System.Int32" }, isStatic: true, isThreadStatic: true, get value() { throw new Error("must not read thread static"); } },
  ] };
  class Value {}
  Object.assign(globalThis, { Il2Cpp: {
    perform: async (fn: () => unknown) => { entries++; return fn(); },
    domain: { tryAssembly: () => ({ image: { tryClass: () => klass } }) },
    String: Value, Object: Value, Array: Value, ValueType: Value,
    MemorySnapshot: { capture: () => ({ objects: Array.from({ length: 3 }, (_, i) => ({ handle: `0x${i}`, class: { fullName: "State" } })), free: () => { freed++; } }) },
  } });
  const first = await api.instances("Game", "State", 2);
  assert.equal(first.total, 3); assert.equal(first.objects.length, 2); assert.equal(first.truncated, true); assert.equal(freed, 1);
  fail = true;
  await assert.rejects(api.instances("Game", "State"), /stale/);
  assert.equal(freed, 2);
  assert.throws(() => api.instances("Game", "State", 0), /Limit/);
  const values = await api.statics("Game", "State");
  assert.equal(values[0].value, "9223372036854775807");
  assert.match(values[1].error!, /Thread-local/);
  assert.doesNotThrow(() => JSON.stringify(values));
  assert.equal(entries, 3);
  assert.throws(() => api.configure("6000.3.5f2"), /Reconnect/);
});
