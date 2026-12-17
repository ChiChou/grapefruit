import { test } from "node:test";
import assert from "node:assert/strict";
import { filename, snapshot } from "../src/lib/swift-export.ts";

test("exports full Swift members, preserving overloads and omitting runtime locations", () => {
  const type = {
    id: "0xabc", descriptor: "0xabc", modulePath: "/private/app", module: "App", name: "Box<T>",
    generic: true, kind: "struct", fields: [{ name: "value", mutable: false }], conformances: ["Hashable"],
    methods: [{ name: "run", kind: "func", address: "0xabc" },
      { name: "run", kind: "func", address: "0xdef", prototype: { args: ["int"], returns: "bool", source: "signature" } }],
  };
  const report = JSON.stringify(snapshot(type));
  assert.doesNotMatch(report, /0x|private/);
  assert.equal(JSON.parse(report).methods.length, 2);
  assert.equal(JSON.parse(report).methods[1].prototype.returns, "bool");
  assert.equal(JSON.parse(report).fields[0].mutable, false);
  assert.equal(filename(type), "swift-App.Box_T_.json");
});
