import { test } from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import RemoteStreamController from "frida-remote-stream";
import type { StreamingApi } from "hono/utils/stream";
import { Transport } from "../lib/transport.ts";

function fixture(unloadFails = false) {
  const calls: string[] = [];
  const controller = new RemoteStreamController();
  const transport = new Transport(
    {
      exports: {},
      post() {},
      message: { connect() {} },
      unload: async () => {
        calls.push("unload");
        if (unloadFails) throw new Error("unload failed");
      },
    },
    {
      detach: async () => {
        calls.push("detach");
      },
    },
    controller,
  );
  let abort: () => void = () => {};
  const output = {
    aborted: false,
    onAbort: (fn: () => void) => {
      abort = fn;
    },
    write: async (_: unknown) => {},
  };
  return {
    transport,
    controller,
    calls,
    output,
    streamer: output as unknown as StreamingApi,
    abort: () => {
      output.aborted = true;
      abort();
    },
  };
}

test("download awaits the HTTP writer before unloading the transport", async () => {
  const f = fixture();
  const release = Promise.withResolvers<void>();
  const started = Promise.withResolvers<void>();
  f.output.write = async () => {
    started.resolve();
    await release.promise;
  };
  const input = Readable.from([Buffer.alloc(1024)]);
  const done = f.transport.pipe(f.streamer, async () => {
    f.controller.events.emit("stream", input);
  });
  await started.promise;
  assert.deepEqual(f.calls, []);
  release.resolve();
  await done;
  assert.deepEqual(f.calls, ["unload", "detach"]);
  assert.equal(input.destroyed, true);
  assert.equal(f.controller.events.listenerCount("stream"), 0);
  await f.transport.close();
  assert.deepEqual(f.calls, ["unload", "detach"]);
});

test("RPC failures and client cancellation release stream listeners and sessions", async () => {
  const failed = fixture();
  await assert.rejects(
    failed.transport.pipe(failed.streamer, async () => {
      throw new Error("read failed");
    }),
    /read failed/,
  );
  assert.deepEqual(failed.calls, ["unload", "detach"]);
  assert.equal(failed.controller.events.listenerCount("stream"), 0);

  const f = fixture();
  const input = new Readable({ read() {} });
  const done = f.transport.pipe(f.streamer, async () => {
    f.controller.events.emit("stream", input);
  });
  f.abort();
  await assert.rejects(done, /cancelled/);
  assert.equal(input.destroyed, true);
  assert.deepEqual(f.calls, ["unload", "detach"]);
  assert.equal(f.controller.events.listenerCount("stream"), 0);
});

test("an already cancelled response does not start a remote read", async () => {
  const f = fixture();
  f.abort();
  let pulls = 0;
  await assert.rejects(
    f.transport.pipe(f.streamer, async () => {
      pulls++;
    }),
    /cancelled/,
  );
  assert.equal(pulls, 0);
  assert.deepEqual(f.calls, ["unload", "detach"]);
});

test("detach still runs when script unloading fails", async () => {
  const f = fixture(true);
  await assert.rejects(f.transport.close(), /unload failed/);
  assert.deepEqual(f.calls, ["unload", "detach"]);
});
