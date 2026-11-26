import { test } from "node:test";
import assert from "node:assert/strict";
import { pairs, type Message } from "../src/lib/bridge-sequence.ts";
const message = (id: number, phase: string, callId?: string, channel = "channel"): Message => ({ id, timestamp: new Date(id*10), channel, method: "repeat", direction: phase === "request" ? "dart" : "native", event: { callId, phase } });
test("bridge pairs require unique IDs and opposite directions, never method-name proximity", () => {
  const input = [message(1,"request","a"), message(2,"request","b"), message(3,"result","b"), message(4,"result","a"), message(5,"request"), message(6,"result")];
  const result = pairs(input);
  assert.deepEqual(result.get(1), { peer: 4, elapsed: 30 });
  assert.deepEqual(result.get(2), { peer: 3, elapsed: 10 });
  assert.equal(result.has(5), false);
  assert.equal(pairs([...input, message(7,"result","a")]).has(1), false);
  assert.equal(pairs([message(1,"request","c","one"),message(2,"result","c","two")]).size, 0);
  assert.equal(pairs([message(2,"request","a"),message(1,"result","a")]).size, 0);
});
