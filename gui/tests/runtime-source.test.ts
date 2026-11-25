import { it } from "node:test";
import assert from "node:assert/strict";
import { bundlePath } from "../src/lib/runtime-source.ts";

it("resolves target file URLs without treating development servers as local files", () => {
  assert.equal(bundlePath("file:///app/main%20bundle.hbc"), "/app/main bundle.hbc");
  assert.equal(bundlePath("/data/app/main.hbc"), "/data/app/main.hbc");
  for (const value of [null, "assets://index.android.bundle", "http://localhost:8081/index.bundle", "file://remote/main.hbc", "file:///%xx"])
    assert.equal(bundlePath(value), undefined);
});
