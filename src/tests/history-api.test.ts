import { describe, it, afterEach } from "node:test";
import assert from "node:assert";
import app from "../app.ts";
import { CryptoStore } from "../lib/store/crypto.ts";
import { NSURLStore } from "../lib/store/nsurl.ts";
import { FlutterStore } from "../lib/store/flutter.ts";
import { JNIStore } from "../lib/store/jni.ts";
import { XPCStore } from "../lib/store/xpc.ts";

const device = "test-history-api";
const identifier = "com.test.app";

describe("Crypto Logs API", () => {
  afterEach(() => {
    new CryptoStore(device, identifier).rm();
  });

  it("should return empty crypto logs", async () => {
    const r = await app.request(`/api/history/crypto/${device}/${identifier}`);
    assert.strictEqual(r.status, 200);
    const body = (await r.json()) as { logs: unknown[]; total: number };
    assert.deepStrictEqual(body.logs, []);
    assert.strictEqual(body.total, 0);
  });

  it("should return inserted crypto logs", async () => {
    const cryptoStore = new CryptoStore(device, identifier);
    cryptoStore.append({
      symbol: "CCCrypt",
      dir: "encrypt",
    });
    cryptoStore.append({
      symbol: "SecKeyEncrypt",
      dir: "decrypt",
    });

    const r = await app.request(`/api/history/crypto/${device}/${identifier}`);
    const body = (await r.json()) as { logs: any[]; total: number };
    assert.strictEqual(body.total, 2);
    assert.strictEqual(body.logs.length, 2);
    // newest first
    assert.strictEqual(body.logs[0].symbol, "SecKeyEncrypt");
    assert.strictEqual(body.logs[1].symbol, "CCCrypt");
  });

  it("should return extra and backtrace as parsed objects", async () => {
    const cryptoStore = new CryptoStore(device, identifier);
    cryptoStore.append({
      symbol: "CCCrypt",
      dir: "encrypt",
      extra: { algo: "AES" },
      backtrace: ["0x1000", "0x2000"],
    });

    const r = await app.request(`/api/history/crypto/${device}/${identifier}`);
    const body = (await r.json()) as { logs: any[] };
    assert.strictEqual(typeof body.logs[0].extra, "object");
    assert.strictEqual(body.logs[0].extra.algo, "AES");
    assert(Array.isArray(body.logs[0].backtrace));
    assert.strictEqual(body.logs[0].backtrace[0], "0x1000");
  });

  it("should paginate crypto logs", async () => {
    const cryptoStore = new CryptoStore(device, identifier);
    for (let i = 0; i < 5; i++) {
      cryptoStore.append({ symbol: `sym${i}`, dir: "enc" });
    }

    const r = await app.request(
      `/api/history/crypto/${device}/${identifier}?limit=2&offset=1`,
    );
    const body = (await r.json()) as {
      logs: any[];
      total: number;
      limit: number;
      offset: number;
    };
    assert.strictEqual(body.logs.length, 2);
    assert.strictEqual(body.total, 5);
  });

  it("should clear crypto logs", async () => {
    const cryptoStore = new CryptoStore(device, identifier);
    cryptoStore.append({ symbol: "s", dir: "enc" });

    const r = await app.request(`/api/history/crypto/${device}/${identifier}`, {
      method: "DELETE",
    });
    assert.strictEqual(r.status, 204);

    const r2 = await app.request(`/api/history/crypto/${device}/${identifier}`);
    const body = (await r2.json()) as { total: number };
    assert.strictEqual(body.total, 0);
  });
});

describe("NSURL API", () => {
  afterEach(() => {
    new NSURLStore(device, identifier).rm();
  });

  it("should return empty NSURL records", async () => {
    const r = await app.request(`/api/history/nsurl/${device}/${identifier}`);
    assert.strictEqual(r.status, 200);
    const body = (await r.json()) as { requests: unknown[]; total: number };
    assert.deepStrictEqual(body.requests, []);
    assert.strictEqual(body.total, 0);
  });

  it("should return upserted NSURL requests", async () => {
    const nsurlStore = new NSURLStore(device, identifier);
    nsurlStore.upsert({
      event: "requestWillBeSent",
      requestId: "req-1",
      timestamp: 1000,
      request: { method: "GET", url: "https://example.com/api", headers: {} },
    });
    nsurlStore.upsert({
      event: "responseReceived",
      requestId: "req-1",
      timestamp: 1100,
      response: { statusCode: 200, mimeType: "application/json", expectedContentLength: 0, headers: {} },
    });

    const r = await app.request(`/api/history/nsurl/${device}/${identifier}`);
    const body = (await r.json()) as { requests: any[]; total: number };
    assert.strictEqual(body.total, 1);
    assert.strictEqual(body.requests[0].method, "GET");
    assert.strictEqual(body.requests[0].url, "https://example.com/api");
    assert.strictEqual(body.requests[0].statusCode, 200);
  });

  it("should clear NSURL records", async () => {
    const nsurlStore = new NSURLStore(device, identifier);
    nsurlStore.upsert({
      event: "requestWillBeSent",
      requestId: "req-1",
      timestamp: 1000,
      request: { method: "POST", url: "https://example.com", headers: {} },
    });

    const r = await app.request(`/api/history/nsurl/${device}/${identifier}`, {
      method: "DELETE",
    });
    assert.strictEqual(r.status, 204);

    const r2 = await app.request(`/api/history/nsurl/${device}/${identifier}`);
    const body = (await r2.json()) as { total: number };
    assert.strictEqual(body.total, 0);
  });

  it("should isolate NSURL records by device/identifier", async () => {
    const nsurlStore = new NSURLStore(device, identifier);
    nsurlStore.upsert({
      event: "requestWillBeSent",
      requestId: "req-1",
      timestamp: 1000,
      request: { method: "GET", url: "https://a.com", headers: {} },
    });

    const otherNsurl = new NSURLStore(device, "com.other.app");
    otherNsurl.upsert({
      event: "requestWillBeSent",
      requestId: "req-2",
      timestamp: 1000,
      request: { method: "GET", url: "https://b.com", headers: {} },
    });

    const r = await app.request(`/api/history/nsurl/${device}/${identifier}`);
    const body = (await r.json()) as { total: number };
    assert.strictEqual(body.total, 1);

    // cleanup other
    otherNsurl.rm();
  });
});

describe("Flutter Logs API", () => {
  afterEach(() => {
    new FlutterStore(device, identifier).rm();
  });

  it("should return empty flutter logs", async () => {
    const r = await app.request(`/api/history/flutter/${device}/${identifier}`);
    assert.strictEqual(r.status, 200);
    const body = (await r.json()) as { logs: unknown[]; total: number };
    assert.deepStrictEqual(body.logs, []);
    assert.strictEqual(body.total, 0);
  });

  it("should return inserted flutter logs", async () => {
    const store = new FlutterStore(device, identifier);
    store.append({
      type: "method",
      dir: "native",
      channel: "plugins.flutter.io/share",
      method: "share",
      args: { text: "hello" },
    });
    store.append({
      type: "event",
      dir: "dart",
      channel: "flutter/lifecycle",
    });

    const r = await app.request(`/api/history/flutter/${device}/${identifier}`);
    const body = (await r.json()) as { logs: any[]; total: number };
    assert.strictEqual(body.total, 2);
    assert.strictEqual(body.logs.length, 2);
    // newest first
    assert.strictEqual(body.logs[0].channel, "flutter/lifecycle");
    assert.strictEqual(body.logs[0].type, "event");
    assert.strictEqual(body.logs[1].channel, "plugins.flutter.io/share");
    assert.strictEqual(body.logs[1].data.method, "share");
    assert.strictEqual(body.logs[1].data.args.text, "hello");
  });

  it("should clear flutter logs", async () => {
    const store = new FlutterStore(device, identifier);
    store.append({
      type: "method",
      dir: "native",
      channel: "test/channel",
    });

    const r = await app.request(
      `/api/history/flutter/${device}/${identifier}`,
      {
        method: "DELETE",
      },
    );
    assert.strictEqual(r.status, 204);

    const r2 = await app.request(
      `/api/history/flutter/${device}/${identifier}`,
    );
    const body = (await r2.json()) as { total: number };
    assert.strictEqual(body.total, 0);
  });
});

describe("JNI Logs API", () => {
  afterEach(() => {
    new JNIStore(device, identifier).rm();
  });

  it("should return empty jni logs", async () => {
    const r = await app.request(`/api/history/jni/${device}/${identifier}`);
    assert.strictEqual(r.status, 200);
    const body = (await r.json()) as { logs: unknown[]; total: number };
    assert.deepStrictEqual(body.logs, []);
    assert.strictEqual(body.total, 0);
  });

  it("should return inserted jni logs", async () => {
    const store = new JNIStore(device, identifier);
    store.append({
      subject: "jni",
      type: "call",
      method: "GetStringUTFChars",
      callType: "JNIEnv",
      threadId: 1,
      args: ["0x1234"],
      ret: "hello",
      library: "libnative.so",
    });
    store.append({
      subject: "jni",
      type: "call",
      method: "FindClass",
      callType: "JNIEnv",
      threadId: 2,
      args: ["com/example/Test"],
      ret: "0x5678",
    });

    const r = await app.request(`/api/history/jni/${device}/${identifier}`);
    const body = (await r.json()) as { logs: any[]; total: number };
    assert.strictEqual(body.total, 2);
    assert.strictEqual(body.logs.length, 2);
    // newest first
    assert.strictEqual(body.logs[0].method, "FindClass");
    assert.strictEqual(body.logs[1].method, "GetStringUTFChars");
    assert.strictEqual(body.logs[1].library, "libnative.so");
  });

  it("should filter by method", async () => {
    const store = new JNIStore(device, identifier);
    store.append({
      subject: "jni",
      type: "call",
      method: "GetStringUTFChars",
      callType: "JNIEnv",
      threadId: 1,
      args: [],
      ret: "",
    });
    store.append({
      subject: "jni",
      type: "call",
      method: "FindClass",
      callType: "JNIEnv",
      threadId: 1,
      args: [],
      ret: "",
    });

    const r = await app.request(
      `/api/history/jni/${device}/${identifier}?method=FindClass`,
    );
    const body = (await r.json()) as { logs: any[]; total: number };
    assert.strictEqual(body.total, 1);
    assert.strictEqual(body.logs[0].method, "FindClass");
  });

  it("should clear jni logs", async () => {
    const store = new JNIStore(device, identifier);
    store.append({
      subject: "jni",
      type: "call",
      method: "FindClass",
      callType: "JNIEnv",
      threadId: 1,
      args: [],
      ret: "",
    });

    const r = await app.request(`/api/history/jni/${device}/${identifier}`, {
      method: "DELETE",
    });
    assert.strictEqual(r.status, 204);

    const r2 = await app.request(`/api/history/jni/${device}/${identifier}`);
    const body = (await r2.json()) as { total: number };
    assert.strictEqual(body.total, 0);
  });
});

describe("XPC Logs API", () => {
  afterEach(() => {
    new XPCStore(device, identifier).rm();
  });

  it("should return empty xpc logs", async () => {
    const r = await app.request(`/api/history/xpc/${device}/${identifier}`);
    assert.strictEqual(r.status, 200);
    const body = (await r.json()) as { logs: unknown[]; total: number };
    assert.deepStrictEqual(body.logs, []);
    assert.strictEqual(body.total, 0);
  });

  it("should return inserted xpc logs", async () => {
    const store = new XPCStore(device, identifier);
    store.append({
      event: "sent",
      dir: ">",
      name: "com.apple.springboard",
      peer: 42,
      message: { type: "xpc", key: "value" },
    });
    store.append({
      event: "received",
      dir: "<",
      name: "com.apple.cfprefsd",
      message: { type: "nsxpc", method: "getPrefs" },
    });

    const r = await app.request(`/api/history/xpc/${device}/${identifier}`);
    const body = (await r.json()) as { logs: any[]; total: number };
    assert.strictEqual(body.total, 2);
    assert.strictEqual(body.logs.length, 2);
    // newest first
    assert.strictEqual(body.logs[0].protocol, "nsxpc");
    assert.strictEqual(body.logs[0].service, "com.apple.cfprefsd");
    assert.strictEqual(body.logs[1].protocol, "xpc");
    assert.strictEqual(body.logs[1].peer, 42);
  });

  it("should filter by protocol", async () => {
    const store = new XPCStore(device, identifier);
    store.append({
      event: "sent",
      dir: ">",
      message: { type: "xpc" },
    });
    store.append({
      event: "sent",
      dir: ">",
      message: { type: "nsxpc" },
    });

    const r = await app.request(
      `/api/history/xpc/${device}/${identifier}?protocol=nsxpc`,
    );
    const body = (await r.json()) as { logs: any[]; total: number };
    assert.strictEqual(body.total, 1);
    assert.strictEqual(body.logs[0].protocol, "nsxpc");
  });

  it("should clear xpc logs", async () => {
    const store = new XPCStore(device, identifier);
    store.append({
      event: "sent",
      dir: ">",
      message: { type: "xpc" },
    });

    const r = await app.request(`/api/history/xpc/${device}/${identifier}`, {
      method: "DELETE",
    });
    assert.strictEqual(r.status, 204);

    const r2 = await app.request(`/api/history/xpc/${device}/${identifier}`);
    const body = (await r2.json()) as { total: number };
    assert.strictEqual(body.total, 0);
  });
});
