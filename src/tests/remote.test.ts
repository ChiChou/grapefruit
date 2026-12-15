import { X509Certificate } from "node:crypto";
import assert from "node:assert/strict";
import { test } from "node:test";
import { rootCertificates } from "node:tls";
import type { Device } from "frida";
import { remote } from "../routes/remote.ts";

function fixture() {
  const calls: unknown[] = [];
  const app = remote({
    async addRemoteDevice(host, options) {
      calls.push({ host, options });
      if (host === "error") throw new Error(options?.token);
      return {} as Device;
    },
    async getDeviceById() { throw new Error(); },
    async removeRemoteDevice() {},
  });
  const put = (body?: unknown, host = "device", type = "application/json") =>
    app.request("/" + host, {
      method: "PUT", headers: { "Content-Type": type }, body: JSON.stringify(body),
    });
  return { calls, put };
}

test("remote device accepts plain and secured connections", async () => {
  const { calls, put } = fixture();
  const certificate = rootCertificates[0];
  const options = { origin: "https://device.example", token: "secret", certificate };
  assert.equal((await put()).status, 204);
  assert.equal((await put(options)).status, 204);
  assert.equal((await put({ token: "token-only" })).status, 204);
  assert.deepEqual(calls, [
    { host: "device", options: {} },
    { host: "device", options: { ...options, certificate: new X509Certificate(certificate).toString() } },
    { host: "device", options: { token: "token-only" } },
  ]);
});

test("remote device rejects paths, keys, malformed options and header injection", async () => {
  const { calls, put } = fixture();
  for (const body of [
    { certificate: "/tmp/server.pem" },
    { certificate: rootCertificates[0] + "\n-----BEGIN PRIVATE KEY-----" },
    { certificate: "-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----" },
    { origin: "https://example.test\r\nOther: value" },
    { token: "bad\0value" }, { token: 1 }, { unknown: true }, null,
  ]) {
    assert.equal((await put(body)).status, 400);
  }
  assert.equal((await put({ token: "a" }, "device", "text/plain")).status, 415);
  assert.equal((await put({ token: "a".repeat(65536) })).status, 413);
  assert.deepEqual(calls, []);
});

test("remote errors do not echo credentials", async () => {
  const { put } = fixture();
  const response = await put({ token: "do-not-echo" }, "error");
  assert.equal(response.status, 502);
  assert.doesNotMatch(await response.text(), /do-not-echo/);
});
