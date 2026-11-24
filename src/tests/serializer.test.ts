import { it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { process as serialize } from "../lib/serializer.ts";

it("serializes Frida process parent IDs as JSON numbers", async () => {
  const app = new Hono().get("/processes", (c) => c.json(
    [1n, 0n, 42, undefined].map((ppid) => serialize({
      name: "example",
      pid: 123,
      parameters: { ppid, path: "/bin/example", user: "mobile" },
    })),
  ));
  const response = await app.request("/processes");
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), [1, 0, 42, undefined].map((ppid) => ({
    name: "example",
    pid: 123,
    path: "/bin/example",
    user: "mobile",
    ...(ppid === undefined ? {} : { ppid }),
  })));
});
