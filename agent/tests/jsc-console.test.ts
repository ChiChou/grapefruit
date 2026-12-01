import { test } from "node:test";
import assert from "node:assert/strict";
import { inspector } from "../src/common/console.ts";

test("live inspector expands lazily, preserves identity and never invokes getters implicitly", () => {
  const call = inspector();
  let reads = 0;
  const object: Record<string, unknown> = { count: 1, get secret() { reads++; return { result: 42 }; } };
  object.self = object;
  const root = JSON.parse(call("capture", object)).value;
  assert.equal(reads, 0);
  object.count = 2;
  const page = JSON.parse(call("properties", root.id, 0));
  assert.equal(page.items.find((p: any) => p.name === "count").value.description, "2");
  assert.equal(page.items.find((p: any) => p.name === "self").value.id, root.id);
  assert.equal(page.items.find((p: any) => p.name === "secret").getter, true);
  assert.equal(reads, 0);
  const result = JSON.parse(call("getter", root.id, JSON.stringify({ key: JSON.stringify("secret"), symbol: false })));
  assert.equal(reads, 1);
  assert.equal(result.value.type, "object");
});

test("console values preserve special primitives, full strings, functions, symbols and paging", () => {
  const call = inspector();
  for (const [input, type, description] of [[undefined, "undefined", "undefined"], [null, "null", "null"], [NaN, "number", "NaN"], [-0, "number", "-0"], [123n, "bigint", "123"]]) {
    const value = JSON.parse(call("capture", input)).value;
    assert.equal(value.type, type); assert.equal(value.description, description);
  }
  const text = "long😀\n".repeat(1000);
  const string = JSON.parse(call("capture", text)).value;
  assert.equal(string.truncated, true);
  assert.equal(JSON.parse(JSON.parse(call("text", string.id)).text), text);
  const fn = function example() { return 1; };
  assert.equal(JSON.parse(JSON.parse(call("text", JSON.parse(call("capture", fn)).value.id)).text), fn.toString());
  const symbol = Symbol("key"); const object = { [symbol]: 42, ...Object.fromEntries(Array.from({ length: 150 }, (_, i) => [String(i), i])) };
  const root = JSON.parse(call("capture", object)).value;
  const first = JSON.parse(call("properties", root.id, 0));
  assert.equal(first.items.length, 100); assert.equal(first.next, 100);
  const second = JSON.parse(call("properties", root.id, first.next));
  assert.equal(second.items.length, 51); assert.equal(second.items.at(-1).symbol, true);
  call("clear", ""); assert.match(JSON.parse(call("properties", root.id, 0)).error, /expired/);
  const other = inspector(); assert.notEqual(JSON.parse(other("capture", {})).value.id, root.id);
});


test("previews and full strings survive UTF-16 boundaries and lone surrogates", () => {
  const call = inspector();
  for (const text of ["α😀".repeat(500), "\ud800", "a\udfffz"]) {
    const result = JSON.parse(call("capture", text)).value;
    assert.equal(result.description.isWellFormed(), true);
    assert.equal(JSON.parse(JSON.parse(call("text", result.id)).text), text);
  }
  const key = "\ud800";
  const object = { get [key]() { return 42; } };
  const root = JSON.parse(call("capture", object)).value;
  const property = JSON.parse(call("properties", root.id, 0)).items[0];
  assert.equal(property.name.isWellFormed(), true);
  assert.equal(property.key.isWellFormed(), true);
  assert.equal(JSON.parse(call("getter", root.id, JSON.stringify(property))).value.description, "42");
});

test("completion lists live globals and members without invoking getters", () => {
  const call = inspector();
  let reads = 0;
  Object.defineProperty(globalThis, "fixtureCompletion", { configurable: true, value: { alpha: 1, get alarm() { reads++; return 2; } } });
  try {
    const global = JSON.parse(call("complete", "fixtureComp"));
    assert.equal(global.prefix, "fixtureComp");
    assert.ok(global.items.includes("fixtureCompletion"));
    const member = JSON.parse(call("complete", "fixtureCompletion.al"));
    assert.equal(member.prefix, "al");
    assert.deepEqual(member.items, ["alarm", "alpha"]);
    assert.equal(reads, 0);
    assert.deepEqual(JSON.parse(call("complete", "fixtureCompletion.alarm.to" )).items, []);
    assert.equal(reads, 0);
  } finally { delete (globalThis as Record<string, unknown>).fixtureCompletion; }
});

test("ArrayBuffer values expose lazy byte pages", () => {
  const call = inspector();
  const buffer = new Uint8Array(Array.from({ length: 300 }, (_, index) => index & 0xff)).buffer;
  const value = JSON.parse(call("capture", buffer)).value;
  assert.equal(value.description, "ArrayBuffer(300)");
  const first = JSON.parse(call("bytes", value.id, 0));
  assert.equal(first.items.length, 256);
  assert.equal(first.next, 256);
  assert.deepEqual(first.items.slice(0, 4), [0, 1, 2, 3]);
  const second = JSON.parse(call("bytes", value.id, first.next));
  assert.equal(second.offset, 256);
  assert.equal(second.items.length, 44);
  assert.equal(second.next, undefined);
});

test("global name snapshots include every name without reading global getters", () => {
  const call = inspector();
  const names = Array.from({ length: 250 }, (_, index) => `fixtureGlobal${index}`);
  let reads = 0;
  for (const name of names) Object.defineProperty(globalThis, name, { configurable: true, get() { reads++; return {}; } });
  try {
    const snapshot: string[] = JSON.parse(call("globals", ""));
    for (const name of names) assert.ok(snapshot.includes(name));
    assert.equal(reads, 0);
  } finally {
    for (const name of names) delete (globalThis as Record<string, unknown>)[name];
  }
});
