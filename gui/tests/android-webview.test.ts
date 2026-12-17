import assert from "node:assert/strict";
import { test } from "node:test";
import { status } from "../src/lib/webview-interfaces.ts";

test("keeps unavailable, partial and legacy provider results distinct from a confirmed empty list", () => {
  assert.equal(status({ interfaces: [] }), "bridge_unavailable");
  assert.equal(status({ interfaces: [], interfacesComplete: false }), "bridge_unavailable");
  assert.equal(status({ interfaces: ["Demo"], interfacesComplete: false }), "bridge_partial");
  assert.equal(status({ interfaces: [], interfacesComplete: true }), "bridge_empty");
  assert.equal(status({ interfaces: ["Demo"], interfacesComplete: true }), "bridge_reported");
});
