import { test } from "node:test";
import assert from "node:assert/strict";
import { follow, viewKey } from "../src/lib/analysis/follow.ts";
import { initial, visit } from "../src/lib/analysis/model.ts";
test("linked analysis views share the navigator cursor and retain one view per mode", () => {
  let state = initial();
  for (const [item, mode] of [["0", "disassembly"], ["0", "graph"], ["1", "graph"], ["1", "decompiled"]] as const) state = visit(state, { section: "functions", item, mode });
  const linked = follow(state);
  assert.deepEqual(linked.tabs.map(viewKey), ["functions:disassembly", "functions:graph", "functions:decompiled"]);
  assert(linked.tabs.every((tab) => tab.item === "1"));
  const back = follow({ ...linked, cursor: 1 });
  assert(back.tabs.every((tab) => tab.item === "0"));
  assert.equal(viewKey(back.tabs[1]), viewKey(linked.tabs[1]));
});
test("strings keep their location while code follows the last function", () => {
  let state = visit(initial(), { section: "functions", item: "0", mode: "graph" });
  state = visit(state, { section: "strings" });
  assert.deepEqual(follow(state).tabs, [{ section: "functions", item: "0", mode: "graph" }, { section: "strings" }]);
});
