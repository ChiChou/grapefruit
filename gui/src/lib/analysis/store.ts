import { detect, initial, key as tabKey } from "./model.ts";
import type { File, Kind, Location, Metadata, Source, State } from "./types.ts";
import { apply, type Patch } from "../../../../agent/src/common/patch.ts";

let database: Promise<IDBDatabase> | undefined;
const events = new EventTarget();
const channel = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel("igf-files");
channel?.addEventListener("message", (event) => events.dispatchEvent(new CustomEvent("change", { detail: event.data })));

export function subscribe(listener: (change: { name: string; id?: string }) => void) {
  const handler = (event: Event) => listener((event as CustomEvent).detail);
  events.addEventListener("change", handler);
  return () => events.removeEventListener("change", handler);
}

function changed(name: string, id?: string) {
  const change = { name, id };
  events.dispatchEvent(new CustomEvent("change", { detail: change }));
  channel?.postMessage(change);
}

function open() {
  return database ??= new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open("igf-files", 2);
    let blocked = false;
    request.onblocked = () => {
      blocked = true; database = undefined;
      reject(new Error("Reload other Grapefruit tabs to update local storage, then reload this tab."));
    };
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains("files")) db.createObjectStore("files", { keyPath: "id" });
      if (!db.objectStoreNames.contains("state")) db.createObjectStore("state");
      if (!db.objectStoreNames.contains("analysis")) db.createObjectStore("analysis", { keyPath: ["file", "key"] }).createIndex("file", "file");
    };
    request.onsuccess = () => {
      if (blocked) { request.result.close(); return; }
      request.result.onversionchange = () => { request.result.close(); database = undefined; };
      resolve(request.result);
    };
    request.onerror = () => { database = undefined; reject(request.error); };
  });
}

async function read<T>(name: string, key: string): Promise<T | undefined> {
  const db = await open();
  return new Promise((resolve, reject) => {
    const request = db.transaction(name).objectStore(name).get(key);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function write(name: string, value: unknown, key?: string) {
  const db = await open();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(name, "readwrite");
    tx.objectStore(name).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error("Could not save file"));
    tx.onerror = () => reject(tx.error);
  });
  changed(name, key);
}

export async function save(name: string, data: ArrayBuffer, source: Source, kind: Kind = detect(name, data)): Promise<File> {
  const file: File = { saved: source.type === "local", id: crypto.randomUUID(), name, data, kind, source, addedAt: Date.now() };
  await write("files", file);
  return file;
}

export async function copy(id: string) {
  const original = await file(id);
  if (!original) throw new Error("File was removed");
  const next: File = { ...original, id: crypto.randomUUID(), saved: false, edited: original.saved === false && original.edited, addedAt: Date.now() };
  await write("files", next);
  try {
    await saveState(next.id, await state(id));
    if (typeof localStorage !== "undefined") for (const key of Object.keys(localStorage)) {
      const prefix = `binary-dock-v1:${id}:`;
      if (!key.startsWith(prefix)) continue;
      const layout = localStorage.getItem(key);
      if (layout === null) continue;
      const suffix = key.slice(prefix.length);
      localStorage.setItem(`binary-dock-v1:${next.id}:${suffix}`, layout);
      if (suffix.endsWith(":linked")) {
        const dock = JSON.parse(layout) as { panels: Record<string, { params?: { tab?: Location } }> };
        let standalone = layout;
        for (const [id, panel] of Object.entries(dock.panels)) {
          if (panel.params?.tab) standalone = standalone.replaceAll(JSON.stringify(id), JSON.stringify(`analysis:${tabKey(panel.params.tab)}`));
        }
        localStorage.setItem(`binary-dock-v1:${next.id}:${suffix.slice(0, -7)}`, standalone);
      }
    }
  } catch (error) { await discard(next.id); throw error; }
  return next;
}

export const file = (id: string) => read<File>("files", id);

export async function patch(id: string, size: number, patches: Patch[]) {
  const db = await open();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(["files", "analysis"], "readwrite");
    const files = tx.objectStore("files");
    const request = files.get(id);
    let failure: unknown;
    request.onsuccess = () => {
      try {
        const file = request.result as File | undefined;
        if (!file || file.data.byteLength !== size) throw new Error("File changed or was removed. Reload before editing again.");
        const data = apply(new Uint8Array(file.data), patches).buffer;
        clearCache(tx, id);
        files.put({ ...file, data, edited: true, revision: (file.revision ?? 0) + 1, kind: detect(file.name, data) });
      } catch (error) { failure = error; tx.abort(); }
    };
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(failure ?? tx.error ?? new Error("Could not save bytes"));
    tx.onerror = () => reject(tx.error);
  });
  changed("files", id);
}
export const state = async (id: string): Promise<State> => (await read<State>("state", id)) ?? initial();
export async function saveState(id: string, value: State) {
  const db = await open();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(["files", "state"], "readwrite");
    const request = tx.objectStore("files").getKey(id);
    request.onsuccess = () => { if (request.result !== undefined) tx.objectStore("state").put(value, id); };
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error);
  });
  changed("state", id);
}

export async function keep(id: string) {
  const db = await open();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction("files", "readwrite");
    const files = tx.objectStore("files");
    const request = files.get(id);
    request.onsuccess = () => { if (request.result) files.put({ ...request.result, saved: true }); else tx.abort(); };
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error ?? new Error("File was removed"));
  });
  changed("files", id);
}

export async function discard(id: string) {
  const db = await open();
  let removed = false;
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(["files", "state", "analysis"], "readwrite");
    const files = tx.objectStore("files"), request = files.get(id);
    request.onsuccess = () => {
      if (request.result?.saved !== false) return;
      files.delete(id); tx.objectStore("state").delete(id); clearCache(tx, id); removed = true;
    };
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error);
  });
  if (removed) {
    if (typeof localStorage !== "undefined") for (const key of Object.keys(localStorage)) {
      if (key.startsWith(`binary-dock-v1:${id}:`)) localStorage.removeItem(key);
    }
    changed("removed", id);
  }
}

export async function list(): Promise<Metadata[]> {
  await migrate();
  const db = await open();
  return new Promise((resolve, reject) => {
    const request = db.transaction("files").objectStore("files").getAll();
    request.onsuccess = () => resolve((request.result as File[])
      .map(({ data, ...file }) => ({ ...file, size: data.byteLength }))
      .sort((a, b) => b.addedAt - a.addedAt));
    request.onerror = () => reject(request.error);
  });
}

export async function remove(id: string) {
  const db = await open();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(["files", "state", "analysis"], "readwrite");
    clearCache(tx, id);
    tx.objectStore("files").delete(id);
    tx.objectStore("state").delete(id);
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error);
    tx.onerror = () => reject(tx.error);
  });
  changed("files", id);
}

let migration: Promise<void> | undefined;
function migrate() {
  return migration ??= (async () => {
    if (await read<boolean>("state", "migrated")) return;
    for (const name of ["hermes-decompiler", "r2-decompiler"]) {
      const old = await new Promise<IDBDatabase | null>((resolve, reject) => {
        const request = indexedDB.open(name);
        request.onupgradeneeded = () => { request.transaction?.abort(); resolve(null); };
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => request.error?.name === "AbortError" ? resolve(null) : reject(request.error);
      });
      if (!old) continue;
      try {
        if (!old.objectStoreNames.contains("files")) continue;
        const entries = await new Promise<Array<{ id: string; name: string; data: ArrayBuffer; addedAt: number }>>((resolve, reject) => {
          const request = old.transaction("files").objectStore("files").getAll();
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(request.error);
        });
        for (const entry of entries) {
          const id = `${name}:${entry.id}`;
          if (await file(id)) continue;
          await write("files", { ...entry, id, kind: name === "hermes-decompiler" ? "hermes" : detect(entry.name, entry.data), source: { type: "local" } } satisfies File);
        }
      } finally { old.close(); }
    }
    await write("state", true, "migrated");
  })().catch((error) => { migration = undefined; throw error; });
}

export async function entry(parent: string, entry: string, path: string, data: ArrayBuffer): Promise<File> {
  const id = `archive:${parent}:${entry}`;
  const existing = await file(id);
  if (existing) return existing;
  const name = path.split("/").pop() || path;
  const next: File = { saved: false, id, name, data: data.slice(0), kind: detect(name, data), source: { type: "archive", parent, entry, path }, addedAt: Date.now() };
  await write("files", next);
  return next;
}

function clearCache(tx: IDBTransaction, id: string) {
  const request = tx.objectStore("analysis").index("file").openKeyCursor(IDBKeyRange.only(id));
  request.onsuccess = () => {
    const cursor = request.result;
    if (!cursor) return;
    tx.objectStore("analysis").delete(cursor.primaryKey);
    cursor.continue();
  };
}

export async function cached<T>(id: string, key: string): Promise<T | undefined> {
  const db = await open();
  return new Promise((resolve, reject) => {
    const request = db.transaction("analysis").objectStore("analysis").get([id, key]);
    request.onsuccess = () => resolve(request.result?.value);
    request.onerror = () => reject(request.error);
  });
}

export async function cache(file: File, key: string, value: unknown) {
  const db = await open();
  return new Promise<void>((resolve, reject) => {
    const tx = db.transaction(["files", "analysis"], "readwrite");
    const request = tx.objectStore("files").get(file.id);
    request.onsuccess = () => {
      const current = request.result as File | undefined;
      if (current && (current.revision ?? 0) === (file.revision ?? 0)) tx.objectStore("analysis").put({ file: file.id, key, value });
    };
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error);
  });
}
