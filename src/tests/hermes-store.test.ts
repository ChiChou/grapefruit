import { describe, it, afterEach } from "node:test";
import assert from "node:assert";
import { HermesStore } from "../lib/store/hermes.ts";

const device = "test-hermes-store";
const identifier = "com.test.app";

describe("Hermes Store", () => {
  const store = new HermesStore(device, identifier);

  afterEach(() => store.rm());

  it("should preserve bytecode blobs", () => {
    const data = Buffer.from([0, 1, 2, 127, 128, 255]);
    store.append(
      {
        url: "file:///disposable.hbc",
        hash: `node-sqlite-${process.pid}-${Date.now()}`,
        size: data.length,
      },
      data,
    );

    const [item] = store.query();
    assert(item, "Hermes record should be returned");
    const blob = store.blob(item.id);
    assert(blob, "Hermes blob should be returned");
    assert.deepStrictEqual(blob.data, data);
  });
});
