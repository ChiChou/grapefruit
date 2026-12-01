import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { live, target } from "./helpers/device.ts";
import { agent } from "../lib/assets.ts";

describe("load agent", () => {
  ["fruity", "droid", "transport", "capture-fruity", "capture-droid"].forEach((variant) => {
    it(`should load ${variant} agent source`, async () => {
      const source = await agent(variant);
      assert(typeof source === "string", "Agent source should be a string");
      assert(source.length > 0, "Agent source should not be empty");
    });
  });

  it("loads the agent into the selected running app", { ...live, timeout: 30_000 }, async () => {
    const { device, pid } = await target();
    const session = await device.attach(pid);
    try {
      const script = await session.createScript(await agent("fruity"));
      try {
        await script.load();
        const interfaces = await script.exports.interfaces() as string[];
        for (const method of ["fs.roots", "fs.ls", "resources.list", "script.evaluate"]) {
          assert(interfaces.includes(method), `Missing RPC: ${method}`);
        }
      } finally {
        await script.unload();
      }
    } finally {
      await session.detach();
    }
  });
});
