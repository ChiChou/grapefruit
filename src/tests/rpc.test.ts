import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test, type TestContext } from "node:test";
import { Server } from "socket.io";
import { io } from "socket.io-client";
import { createAPI } from "../../gui/src/lib/rpc.ts";
import { backend, listener, remote, version, type Request, type Reply } from "../rpc/contract.ts";
import { bind } from "../rpc/session.ts";
import type { SessionSocket } from "../types.ts";

async function server(t: TestContext, connect: (socket: SessionSocket) => void) {
  const http = createServer();
  const sockets = new Server(http);
  sockets.of("/session").on("connection", connect);
  t.after(() => new Promise<void>((done) => sockets.close(() => done())));
  http.listen(0, "127.0.0.1");
  await once(http, "listening");
  const url = `http://127.0.0.1:${(http.address() as AddressInfo).port}/session`;
  return (panel: string, timeout = 2000) => {
    const socket = io(url, {
      auth: { protocol: version }, autoConnect: false, forceNew: true,
      transports: ["websocket"], reconnection: false,
    });
    t.after(() => { socket.disconnect(); });
    const api = createAPI(socket, "fruity", {
      workspace: { activePanel: () => panel },
    }, timeout);
    return { socket, ...api };
  };
}

test("session calls are bidirectional, concurrent and isolated by tab", async (t) => {
  const calls: string[] = [];
  const slow = Promise.withResolvers<void>();
  const open = await server(t, (socket) => {
    bind(socket, {
      async empty(kind) {
        const panel = await socket.data.ui!.workspace.activePanel();
        calls.push(`${panel}:${kind}`);
        if (kind === "agent") await slow.promise;
      },
    });
    socket.emit("ready", 1, version);
  });
  const a = open("first");
  const b = open("second");
  const first = a.backend.logs.clear("agent");
  a.socket.connect();
  b.socket.connect();
  const fast = await Promise.all([a.backend.logs.clear("syslog"), b.backend.logs.clear("syslog")]);
  assert.deepEqual(fast, [true, true]);
  slow.resolve();
  assert.equal(await first, true);
  assert.deepEqual(calls.sort(), ["first:agent", "first:syslog", "second:syslog"]);
  assert.equal(a.socket.io.engine.transport.name, "websocket");
});

test("legacy peers use two-value acknowledgements", async (t) => {
  const open = await server(t, (socket) => {
    socket.on("clearLog", (kind, ack) => ack(null, kind === "agent"));
    socket.on("rpc", (_, method, args, ack) => ack(null, [method, ...args]));
    socket.emit("ready", 1);
  });
  const client = open("legacy");
  client.socket.connect();
  assert.equal(await client.backend.logs.clear("agent"), true);
  assert.deepEqual(await client.fruity.fs.ls("/"), ["ls", "/"]);
});

test("disconnect rejects in-flight calls and reconnect never replays them", async (t) => {
  let count = 0;
  const open = await server(t, (socket) => {
    socket.on("call", (_, ack) => {
      if (++count === 1) socket.disconnect();
      else ack({ ok: true, value: true });
    });
    socket.emit("ready", 1, version);
  });
  const client = open("tab");
  client.socket.connect();
  await assert.rejects(client.backend.logs.clear("agent"), /disconnected/i);
  client.socket.connect();
  await once(client.socket, "ready");
  assert.equal(await client.backend.logs.clear("agent"), true);
  assert.equal(count, 2);
});

test("deadline includes waiting for ready and missing acknowledgements", async (t) => {
  const open = await server(t, (socket) => socket.emit("ready", 1, version));
  const client = open("tab", 50);
  await assert.rejects(client.backend.logs.clear("agent"), /timed out/);
  client.socket.connect();
  await once(client.socket, "ready");
  await assert.rejects(client.backend.logs.clear("agent"), /timed out/);
});

test("dispatch rejects malformed input, inherited methods and invalid results", async () => {
  let calls = 0;
  const receive = listener(backend, {
    logs: { clear() { calls++; throw new Error("private detail"); } },
  });
  const request = { namespace: "logs", method: "clear", args: ["agent"] };
  const send = (input: Request) => new Promise<Reply>((ack) => receive(input, ack));
  receive(request, undefined!);
  for (const invalid of [
    null, { ...request, args: [1] }, { ...request, namespace: "__proto__" },
    { ...request, method: "constructor" }, { ...request, method: "then" },
  ]) {
    assert.equal((await send(invalid!)).ok, false);
  }
  assert.equal(calls, 0);
  assert.deepEqual(await send(request), { ok: false, code: "FAILED", message: "Call failed" });
  assert.equal(calls, 1);
  const api = remote(backend, async () => ({ ok: true, value: 1 }));
  await assert.rejects(api.logs.clear("agent"));
});

test("stopping before ready rejects the queue and prevents late sends", async (t) => {
  const open = await server(t, () => {});
  const client = open("tab");
  const pending = client.backend.logs.clear("agent");
  client.stop();
  await assert.rejects(pending, /disconnected/i);
  await assert.rejects(client.backend.logs.clear("agent"), /disconnected/i);
});

test("old clients can clear logs but never receive reverse calls", async (t) => {
  let cleared = false;
  const open = await server(t, (socket) => {
    bind(socket, { async empty() { cleared = true; } });
    assert.equal(socket.data.ui, undefined);
    socket.emit("ready", 1, version);
  });
  const { socket } = open("tab");
  socket.auth = {};
  socket.connect();
  await once(socket, "ready");
  const result = await new Promise((resolve, reject) => {
    socket.timeout(1000).emit("clearLog", "syslog", (error: Error | null, message: string | null, value: boolean) => {
      if (error || message) reject(error ?? new Error(message!));
      else resolve(value);
    });
  });
  assert.equal(result, true);
  assert.equal(cleared, true);
});

test("duplicate ready events cannot resend a pending mutation", async (t) => {
  let count = 0;
  const open = await server(t, (socket) => {
    socket.on("call", (_, ack) => {
      count++;
      if (count === 1) socket.emit("ready", 1, version);
      ack({ ok: true, value: true });
    });
    socket.emit("ready", 1, version);
  });
  const client = open("tab");
  client.socket.connect();
  await client.backend.logs.clear("agent");
  await client.backend.logs.clear("syslog");
  assert.equal(count, 2);
});
