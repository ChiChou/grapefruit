import { test } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { download, range } from "../lib/download.ts";
import type { Transport } from "../lib/transport.ts";

test("single byte ranges include suffixes, large offsets and EOF clamping", () => {
  assert.deepEqual(range("bytes=2-5", 10), { start: 2, end: 5 });
  assert.deepEqual(range("bytes=8-", 10), { start: 8, end: 9 });
  assert.deepEqual(range("bytes=-3", 10), { start: 7, end: 9 });
  assert.deepEqual(range("bytes=-99", 10), { start: 0, end: 9 });
  assert.deepEqual(range("bytes=2147483650-99999999999999999999", 2147483660), {
    start: 2147483650,
    end: 2147483659,
  });
  for (const value of [
    "bytes=10-",
    "bytes=9-2",
    "bytes=-0",
    "bytes=-",
    "bytes=abc",
    "bytes=99999999999999999999-",
  ]) {
    assert.throws(() => range(value, 10), /not satisfiable/);
  }
  assert.throws(() => range("bytes=0-0", 0));
  assert.equal(range("items=0-1", 10), null);
  assert.equal(range("bytes=0-1,4-5", 10), null);
});

function fixture(size = 10, missing = false) {
  let closed = 0;
  const pulls: unknown[][] = [];
  const transport = {
    script: {
      exports: {
        len: async () => {
          if (missing) throw new Error("missing");
          return size;
        },
        pull: async (...args: unknown[]) => {
          pulls.push(args);
        },
      },
    },
    close: async () => {
      closed++;
    },
    pipe: async (output, pull) => {
      try {
        await pull();
        const [, start, end] = pulls[0] as [string, number, number];
        await output.write(
          Uint8Array.from({ length: end - start + 1 }, (_, i) => start + i),
        );
      } finally {
        await transport.close();
      }
    },
  } as Pick<Transport, "script" | "close" | "pipe">;
  const app = new Hono().on(["GET", "HEAD"], "/file", (c) =>
    download(c, transport, "/tmp/a'b.bin"),
  );
  return { app, pulls, closed: () => closed };
}

test("HTTP ranges stream only the requested bytes and describe the representation", async () => {
  for (const [value, start, end] of [
    ["bytes=2-5", 2, 5],
    ["bytes=8-", 8, 9],
    ["bytes=-3", 7, 9],
    ["bytes=7-100", 7, 9],
  ] as const) {
    const f = fixture();
    const response = await f.app.request("/file", {
      headers: { Range: value },
    });
    assert.equal(response.status, 206);
    assert.equal(
      response.headers.get("Content-Range"),
      `bytes ${start}-${end}/10`,
    );
    assert.equal(
      response.headers.get("Content-Length"),
      String(end - start + 1),
    );
    assert.equal(response.headers.get("Accept-Ranges"), "bytes");
    assert.match(response.headers.get("Content-Disposition")!, /a%27b.bin/);
    assert.deepEqual(
      [...new Uint8Array(await response.arrayBuffer())],
      Array.from({ length: end - start + 1 }, (_, i) => start + i),
    );
    assert.deepEqual(f.pulls, [["/tmp/a'b.bin", start, end]]);
    assert.equal(f.closed(), 1);
  }
});

test("HEAD, empty, missing and unsatisfiable requests close without pulling", async () => {
  for (const [size, missing, method, value, status] of [
    [10, false, "HEAD", "bytes=2-5", 200],
    [0, false, "GET", "", 200],
    [0, false, "GET", "bytes=0-0", 416],
    [10, false, "GET", "bytes=10-", 416],
    [10, true, "GET", "", 404],
  ] as const) {
    const f = fixture(size, missing);
    const response = await f.app.request("/file", {
      method,
      headers: { Range: value },
    });
    assert.equal(response.status, status);
    if (status === 416)
      assert.equal(response.headers.get("Content-Range"), `bytes */${size}`);
    await response.arrayBuffer();
    assert.equal(f.closed(), 1);
    assert.deepEqual(f.pulls, []);
  }
});

test("unsupported multipart ranges and unvalidated If-Range fall back to full content", async () => {
  for (const headers of [
    { Range: "bytes=0-1,5-6" },
    { Range: "bytes=2-3", "If-Range": '"old"' },
  ]) {
    const f = fixture();
    const response = await f.app.request("/file", { headers });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("Content-Range"), null);
    assert.equal((await response.arrayBuffer()).byteLength, 10);
    assert.deepEqual(f.pulls, [["/tmp/a'b.bin", 0, 9]]);
  }
});
