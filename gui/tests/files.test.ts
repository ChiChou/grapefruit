import { it } from "node:test";
import assert from "node:assert/strict";
import { deflateRawSync } from "node:zlib";
import "fake-indexeddb/auto";
import { detect, initial, visit, reuse, bookmark, documents, dismiss, key } from "../src/lib/analysis/model.ts";
import { archive } from "../src/lib/analysis/archive.ts";
import { client } from "../src/lib/analysis/worker.ts";
import * as store from "../src/lib/analysis/store.ts";
import { fetchFile, sessionPath, url } from "../src/lib/analysis/source.ts";
import type { Source } from "../src/lib/analysis/types.ts";
import { apply, validate } from "../../agent/src/common/patch.ts";
import { parse, patches } from "../src/lib/hex-edit.ts";

it("keeps one hex document while retaining address history", () => {
  let state = visit(initial(), { section: "bytes", item: "0x1800" });
  state = visit(state, { section: "bytes", item: "0x1900" });
  assert.equal(documents(state).filter((tab) => tab.section === "bytes").length, 1);
  assert.equal(documents(state).find((tab) => tab.section === "bytes")?.item, "0x1900");
  const back = { ...state, cursor: state.cursor - 1 };
  assert.equal(documents(back).find((tab) => tab.section === "bytes")?.item, "0x1800");
});

it("validates bounded byte replacements and preserves the original on conflicts", () => {
  assert.deepEqual([...parse("aa 00\nFF")], [170, 0, 255]);
  for (const value of ["f", "0g", "", "0x42"]) assert.throws(() => parse(value));
  const original = Uint8Array.of(1, 2, 3, 4);
  const draft = patches(new Map([[3, { before: 4, after: 9 }], [1, { before: 2, after: 8 }], [2, { before: 3, after: 7 }]]));
  assert.deepEqual(draft, [{ offset: 1, before: [2, 3, 4], after: [8, 7, 9] }]);
  assert.deepEqual([...apply(original, draft)], [1, 8, 7, 9]);
  assert.deepEqual([...original], [1, 2, 3, 4]);
  assert.throws(() => apply(original, [{ offset: 0, before: [1], after: [8] }, { offset: 2, before: [5], after: [6] }]), /changed/);
  for (const patch of [
    { offset: -1, before: [1], after: [2] }, { offset: 4, before: [1], after: [2] },
    { offset: 0, before: [1], after: [2, 3] }, { offset: 0, before: [1], after: [256] },
  ]) assert.throws(() => validate(4, [patch]));
  assert.throws(() => validate(4, [draft[0], draft[0]]));
});

it("commits snapshot bytes transactionally and rejects stale or deleted files", async () => {
  const saved = await store.save("test.bin", Uint8Array.of(1, 2, 3, 4).buffer, { type: "local" });
  const patch = [{ offset: 1, before: [2], after: [9] }];
  const writes = await Promise.allSettled([store.patch(saved.id, 4, patch), store.patch(saved.id, 4, patch)]);
  assert.equal(writes.filter((write) => write.status === "fulfilled").length, 1);
  assert.deepEqual([...new Uint8Array((await store.file(saved.id))!.data)], [1, 9, 3, 4]);
  assert.deepEqual([...new Uint8Array(saved.data)], [1, 2, 3, 4]);
  await assert.rejects(store.patch(saved.id, 5, patch), /changed/);
  await store.remove(saved.id);
  await assert.rejects(store.patch(saved.id, 4, patch), /removed/);
});

const data = Uint8Array.of(1, 2, 3).buffer;
it("detects content before filename and offers distinct archive handling", () => {
  const magic = Uint8Array.of(0xc6, 0x1f, 0xbc, 3, 0xc1, 3, 0x19, 0x1f).buffer;
  assert.equal(detect("libapp.so", magic), "hermes");
  assert.equal(detect("sample.apk", Uint8Array.of(80, 75, 3, 4).buffer), "archive");
  assert.equal(detect("App", data), "flutter");
  assert.equal(detect("classes.dex", data), "native");
});
it("keeps navigation branches and bookmarks independent", () => {
  let state = visit(initial(), { section: "functions", item: "0x1000" });
  state = visit(state, { section: "strings", item: "0" });
  state = visit({ ...state, cursor: 1 }, { section: "bytes" });
  assert.deepEqual(state.history.map((entry) => entry.section), ["overview", "functions", "bytes"]);
  state = bookmark(state, state.history[1]);
  assert.equal(state.bookmarks.length, 1);
  state = bookmark(state, state.history[1]);
  assert.equal(state.bookmarks.length, 0);
});
it("retains the code view when navigating functions, references and reloaded state", () => {
  let state = visit(initial(), { section: "functions", item: "1", mode: "decompiled" });
  state = visit(state, { section: "strings", item: "2" });
  state = visit(JSON.parse(JSON.stringify(state)), { section: "functions", item: "3" });
  assert.equal(state.history[state.cursor].mode, "decompiled");
  state = visit(state, { section: "functions", item: "3", mode: "graph" });
  state = visit(state, { section: "functions", item: "4" });
  assert.equal(state.history[state.cursor].mode, "graph");
  assert.equal(state.history[0].section, "overview");
});
it("migrates saved files without deleting the original, then persists independent snapshots", async () => {
  const old = await new Promise<IDBDatabase>((resolve) => {
    const request = indexedDB.open("hermes-decompiler", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("files", { keyPath: "id" });
    request.onsuccess = () => resolve(request.result);
  });
  await new Promise<void>((resolve) => {
    const tx = old.transaction("files", "readwrite");
    tx.objectStore("files").put({ id: "old", name: "bundle.hbc", data, addedAt: 1 });
    tx.oncomplete = () => resolve();
  });
  const imported = await store.list();
  assert.equal(imported.length, 1);
  assert.equal(imported[0].kind, "hermes");
  assert.equal((await store.list()).length, 1);
  const oldEntry = await new Promise((resolve) => {
    const request = old.transaction("files").objectStore("files").get("old");
    request.onsuccess = () => resolve(request.result);
  });
  assert(oldEntry);
  old.close();
  const first = await store.save("file.so", data, { type: "local" });
  const second = await store.save("file.so", data, { type: "local" });
  assert.notEqual(first.id, second.id);
  await store.saveState(first.id, visit(initial(), { section: "functions", item: "0x1000" }));
  assert.equal((await store.state(first.id)).cursor, 1);
  assert.equal((await store.state(second.id)).cursor, 0);
  assert.deepEqual((await store.file(first.id))?.data, data);
  await store.remove(first.id);
  assert.equal(await store.file(first.id), undefined);
  assert(await store.file(second.id));
});
const source: Source = { type: "session", path: "/app/test & name.so", session: { device: "usb/device", pid: 12, platform: "droid", mode: "app", target: "org.test", identifier: "org.test", label: "Test" } };
it("retains session provenance and refetches into a new immutable file", async () => {
  assert.equal(url(source), "/api/download/usb%2Fdevice/12?path=%2Fapp%2Ftest%20%26%20name.so");
  assert.equal(sessionPath(source.session!), "/workspace/droid/usb%2Fdevice/app/org.test");
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response(data);
    const first = await fetchFile("test.so", source);
    const next = await fetchFile("test.so", source);
    assert.notEqual(first.id, next.id);
    assert.deepEqual((await store.file(first.id))?.source, source);
    globalThis.fetch = async () => new Response("offline", { status: 503 });
    await assert.rejects(fetchFile("test.so", source), /503/);
    assert(await store.file(first.id));
  } finally { globalThis.fetch = original; }
});

function zip(method: number) {
  const content = Buffer.from("hello");
  const compressed = method === 8 ? deflateRawSync(content) : content;
  const name = Buffer.from("classes.dex");
  const local = Buffer.alloc(30 + name.length);
  local.writeUInt32LE(0x04034b50); local.writeUInt16LE(name.length, 26); name.copy(local, 30);
  const central = Buffer.alloc(46 + name.length);
  central.writeUInt32LE(0x02014b50); central.writeUInt16LE(method, 10); central.writeUInt32LE(0x3610a686, 16);
  central.writeUInt32LE(compressed.length, 20); central.writeUInt32LE(content.length, 24); central.writeUInt16LE(name.length, 28); name.copy(central, 46);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50); end.writeUInt16LE(1, 10); end.writeUInt32LE(local.length + compressed.length, 16);
  return Uint8Array.from(Buffer.concat([local, compressed, central, end])).buffer;
}
it("extracts stored and deflated APK members and rejects corruption", async () => {
  for (const method of [0, 8]) {
    const analysis = archive(zip(method));
    const entry = analysis.lists.contents![0];
    assert.equal(entry.name, "classes.dex");
    assert.equal(Buffer.from(await analysis.extract!(entry)).toString(), "hello");
  }
  const broken = zip(0);
  new Uint8Array(broken)[41] ^= 1;
  const analysis = archive(broken);
  await assert.rejects(analysis.extract!(analysis.lists.contents![0]), /Damaged/);
  assert.throws(() => archive(new ArrayBuffer(3)), /Invalid/);
});
it("isolates worker request state and rejects pending work on close or crash", async () => {
  const fake = () => ({ onmessage: null as Function | null, onerror: null as Function | null, messages: [] as { id: number }[], postMessage(value: { id: number }) { this.messages.push(value); }, terminate() {} });
  const a = fake(), b = fake();
  const first = client(a as unknown as Worker), second = client(b as unknown as Worker);
  const one = first.call<string>({ type: "cmd" }), two = second.call<string>({ type: "cmd" });
  a.onmessage!({ data: { id: a.messages[0].id, ok: true, result: "first" } });
  assert.equal(await one, "first");
  const rejected = assert.rejects(two, /closed/);
  second.dispose(); await rejected;
  const crashing = first.call({ type: "cmd" });
  const failure = assert.rejects(crashing, /crash/);
  a.onerror!({ message: "crash" }); await failure;
  await assert.rejects(first.call({ type: "cmd" }), /closed/);
});

it("keeps distinct analysis tabs, reuses reference targets, and closes to a neighboring context", () => {
  let state = visit(initial(), { section: "strings", item: "2" });
  state = visit(state, { section: "functions", item: "0", mode: "decompiled" });
  state = visit(state, { section: "functions", item: "1" });
  state = visit(state, { section: "functions", item: "0" });
  assert.equal(documents(state).length, 3);
  assert.equal(documents(JSON.parse(JSON.stringify(state))).length, 3);
  state = dismiss(state, { section: "functions", item: "0", mode: "decompiled" });
  assert.deepEqual(state.history[state.cursor], { section: "strings", item: "2" });
  assert.equal(documents(state).length, 2);
  assert.deepEqual(dismiss(state, { section: "overview" }), state);
  const legacy = { history: [{ section: "functions" as const, item: "5" }], cursor: 0, bookmarks: [] };
  assert.equal(documents(legacy).length, 1);
  assert.equal(documents(visit(legacy, { section: "strings", item: "7" })).length, 2);
});

it("reuses the active analysis tab for catalog selections", () => {
  let state = visit(initial(), { section: "functions", item: "1" });
  state = reuse(state, { section: "functions", item: "2" });
  assert.deepEqual(documents(state).map(key), ["functions:disassembly"]);
  state = visit(state, { section: "strings", item: "3" });
  assert.deepEqual(documents(state).map(key), ["functions:disassembly", "strings:3"]);
  state = reuse(state, { section: "functions", item: "4" });
  assert.deepEqual(documents(state).map(key), ["functions:disassembly"]);
});

it("keeps function representations as separate dockable documents", () => {
  let state = visit(initial(), { section: "functions", item: "1" });
  state = visit(state, { section: "functions", item: "1", mode: "decompiled" });
  state = visit(state, { section: "functions", item: "1", mode: "graph" });
  assert.deepEqual(documents(state).map(key), ["functions:disassembly", "functions:1:decompiled", "functions:1:graph"]);
});

it("file-wide views preserve the catalog selection", () => {
  let state = visit(initial(), { section: "strings", item: "2" });
  state = visit(state, { section: "bytes" });
  assert.equal(state.section, "strings");
  state = visit(state, { section: "sections" });
  assert.equal(state.section, "strings");
  assert(documents(state).some((tab) => key(tab) === "sections:"));
  state = visit(state, { section: "strings" });
  assert.equal(state.section, "strings");
  assert(documents(state).some((tab) => key(tab) === "strings:"));
  state = visit(state, { section: "imports" });
  assert.equal(state.section, "strings");
  assert(documents(state).some((tab) => key(tab) === "imports:"));
  state = visit(state, { section: "exports" });
  assert.equal(state.section, "strings");
  assert(documents(state).some((tab) => key(tab) === "exports:"));
  state = visit(state, { section: "findings" });
  assert.equal(state.section, "strings");
  assert(documents(state).some((tab) => key(tab) === "findings:"));
  state = visit(state, { section: "overview" });
  assert.equal(state.section, "strings");
});

it("archive entries become independent snapshots and reopen without duplication", async () => {
  const archive = await store.save("container.zip", Uint8Array.of(0x50, 0x4b, 3, 4).buffer, { type: "local" });
  const bytes = Uint8Array.of(0x7f, 69, 76, 70).buffer;
  const child = await store.entry(archive.id, "4", "lib/arm64/libtest.so", bytes);
  new Uint8Array(bytes)[0] = 0;
  assert.equal(child.name, "libtest.so");
  assert.equal(new Uint8Array(child.data)[0], 0x7f);
  assert.equal((await store.entry(archive.id, "4", "lib/arm64/libtest.so", bytes)).id, child.id);
  await store.remove(archive.id);
  assert.equal(new Uint8Array((await store.file(child.id))!.data)[0], 0x7f);
  await store.remove(child.id);
});

it("retains uploads and explicit saves but discards temporary snapshots and their state", async () => {
  const uploaded = await store.save("upload.bin", data, { type: "local" });
  const temp = await store.save("remote.bin", data, { type: "session" });
  assert.equal(uploaded.saved, true);
  assert.equal(temp.saved, false);
  await store.saveState(temp.id, { ...initial(), bookmarks: [{ section: "bytes", item: "0x0" }] });
  await store.discard(uploaded.id);
  assert.ok(await store.file(uploaded.id));
  await store.discard(temp.id);
  assert.equal(await store.file(temp.id), undefined);
  await store.saveState(temp.id, { ...initial(), cursor: 9 });
  assert.deepEqual(await store.state(temp.id), initial());
  const child = await store.entry(uploaded.id, "child", "child.bin", data);
  assert.equal(child.saved, false);
  await store.keep(child.id);
  await store.discard(child.id);
  assert.equal((await store.file(child.id))?.saved, true);
  await store.remove(uploaded.id);
  await store.remove(child.id);
});
