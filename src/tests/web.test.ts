import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp, rm, stat, writeFile, readFile } from "node:fs/promises";
import { request, type RequestOptions } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";

import { http, listen, origin, loopback, type Web } from "../lib/web.ts";

function send(options: RequestOptions) {
  return new Promise<number>((resolve, reject) => {
    request(options, (res) => {
      res.resume();
      resolve(res.statusCode!);
    }).on("error", reject).end();
  });
}

async function start(t: TestContext, options: Partial<Web> & { socket?: string } = {}) {
  const config = { host: "127.0.0.1", port: 0, ...options };
  const server = http(() => new Response("ok"), config);
  listen(server, config);
  await once(server, "listening");
  t.after(() => new Promise<void>((done) => server.close(() => done())));
  return server;
}

test("HTTP requires a trusted Host and a matching Origin on writes", async (t) => {
  const server = await start(t);
  const { port } = server.address() as AddressInfo;
  const host = `127.0.0.1:${port}`;
  const target = `http://${host}`;
  const call = (method: string, headers = {}) =>
    send({ hostname: "127.0.0.1", port, method, headers, path: "/api/example" });
  assert.equal(await call("GET"), 200);
  assert.equal(await call("GET", { "Sec-Fetch-Site": "none" }), 200);
  assert.equal(await call("GET", { "Sec-Fetch-Site": "cross-site" }), 403);
  assert.equal(await call("GET", { Referer: "https://other.example/" }), 403);
  assert.equal(await call("GET", { Host: "other.example", "X-Forwarded-Host": host }), 403);
  for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
    assert.equal(await call(method, { Origin: target }), 200);
    assert.equal(await call(method), 403);
    for (const bad of ["null", "https://" + host, "http://127.0.0.1", "http://localhost:" + port]) {
      assert.equal(await call(method, { Origin: bad }), 403);
    }
    assert.equal(await call(method, { Origin: target, "Sec-Fetch-Site": "same-site" }), 403);
    assert.equal(await call(method, { Host: "other.example", Origin: "http://other.example" }), 403);
  }
});

test("proxy origins are exact and forwarding headers do not grant access", async (t) => {
  const server = await start(t, { origin: origin("https://igf.example") });
  const { port } = server.address() as AddressInfo;
  const headers = { Host: "igf.example", Origin: "https://igf.example" };
  const call = (extra = {}) => send({ hostname: "127.0.0.1", port, method: "POST", headers: { ...headers, ...extra } });
  assert.equal(await call(), 200);
  assert.equal(await call({ Origin: "https://igf.example.evil" }), 403);
  assert.equal(await call({ Origin: "http://igf.example" }), 403);
  assert.equal(await call({ Host: "evil", "X-Forwarded-Host": "igf.example" }), 403);
  for (const value of ["*", "null", "file:///tmp", "https://user@igf.example", "https://igf.example/path"]) {
    assert.throws(() => origin(value));
  }
});

test("dev proxy preserves the browser Host, restricted to configured loopback port", async (t) => {
  const server = await start(t, { devPort: 5173 });
  const { port } = server.address() as AddressInfo;
  for (const host of ["localhost:5173", "127.0.0.1:5173", "localhost:5174", "evil.example:5173"]) {
    const headers = { Host: host, Origin: "http://" + host };
    assert.equal(await send({ hostname: "127.0.0.1", port, method: "POST", headers }),
      host === "localhost:5173" || host === "127.0.0.1:5173" ? 200 : 403);
  }
});

test("only loopback addresses suppress the exposure warning", () => {
  for (const host of ["::1", "127.0.0.1", "127.1.2.3"]) assert(loopback(host));
  for (const host of ["0.0.0.0", "::", "192.168.1.1", "127.example"]) assert(!loopback(host));
});

test("Unix listener restricts socket permissions and preserves occupied paths", {
  skip: process.platform === "win32",
}, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "igf-web-"));
  const socket = join(dir, "web.sock");
  const config = { host: "127.0.0.1", socket, port: 0, origin: "https://igf.example" };
  const server = http(() => new Response("ok"), config);
  try {
    assert.throws(() => listen(server, { ...config, origin: undefined }), /origin/);
    listen(server, config);
    await once(server, "listening");
    assert.equal(server.address(), socket);
    assert.equal((await stat(socket)).mode & 0o777, 0o660);
    const headers = { Host: "igf.example", Origin: config.origin };
    assert.equal(await send({ socketPath: socket, method: "POST", headers }), 200);
    assert.equal(await send({ socketPath: socket, method: "POST" }), 403);
    await new Promise<void>((done) => server.close(() => done()));
    await writeFile(socket, "keep", { flag: "wx" });
    const other = http(() => new Response(), config);
    listen(other, config);
    await assert.rejects(once(other, "listening"), { code: "EADDRINUSE" });
    assert.equal(await readFile(socket, "utf8"), "keep");
  } finally {
    if (server.listening) server.close();
    await rm(dir, { recursive: true, force: true });
  }
});
