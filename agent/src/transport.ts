import ObjC from "frida-objc-bridge";
import Java from "frida-java-bridge";

import type { JavaHandle, ZipFile } from "./droid/bridge/wrapper.js";
import { mkdirp as objcMkdirp } from "./fruity/modules/fs.js";
import { mkdirp as javaMkdirp } from "./droid/modules/fs.js";
import { parseMachO, readEncryptionInfo } from "./fruity/parser/macho.js";

import fs from "frida-fs";
import { createReadStream } from "frida-fs";
import path from "path";
import RemoteStreamController, { type Packet } from "frida-remote-stream";

rpc.exports.len = function (path: string) {
  return fs.statSync(path).size;
};

/**
 * Get the uncompressed size of an entry inside a ZIP (APK) file.
 */
rpc.exports.zipLen = function (apkPath: string, entryName: string): number {
  let result = -1;
  Java.perform(() => {
    const ZipFileCls = Java.use("java.util.zip.ZipFile");
    const zip: ZipFile = ZipFileCls.$new(apkPath);
    try {
      const entry = zip.getEntry(entryName);
      if (!entry) throw new Error(`Entry not found: ${entryName}`);
      result = entry.getSize();
    } finally {
      zip.close();
    }
  });
  return result;
};

/**
 * Stream a ZIP entry via frida-remote-stream.
 */
rpc.exports.pullZip = function (apkPath: string, entryName: string) {
  Java.perform(() => {
    const ZipFileCls = Java.use("java.util.zip.ZipFile");
    const zip: ZipFile = ZipFileCls.$new(apkPath);
    try {
      const entry = zip.getEntry(entryName);
      if (!entry) throw new Error(`Entry not found: ${entryName}`);

      const inputStream = zip.getInputStream(entry);
      // Java.array() returns a Java Wrapper at runtime despite any[] typedef
      const buffer = Java.array(
        "byte",
        new Array(DUMP_CHUNK_SIZE).fill(0),
      ) as unknown as Java.Wrapper;
      const label = `${Process.id}:zip:${apkPath}:${entryName}`;
      const controller = new RemoteStreamController();

      controller.events.on("send", ({ stanza, data }: Packet) => {
        send(
          {
            name: "+stream",
            payload: stanza,
          },
          data?.buffer as ArrayBuffer,
        );
      });

      function onStreamMessage(
        message: { payload: { [key: string]: string } },
        data: ArrayBuffer | null,
      ) {
        controller.receive({
          stanza: message.payload,
          data: data as unknown as Buffer<ArrayBufferLike>,
        });
        recv("+stream", onStreamMessage);
      }
      recv("+stream", onStreamMessage);

      const writable = controller.open(label, { meta: { type: "data" } });

      const env = Java.vm.getEnv();
      const bufHandle = (buffer as JavaHandle).$h;

      let len: number;
      while ((len = inputStream.read(buffer)) !== -1) {
        // Fast JNI copy: GetByteArrayElements instead of element-by-element
        const ptr = env.getByteArrayElements(bufHandle);
        const chunk = ptr.readByteArray(len)!;
        env.releaseByteArrayElements(bufHandle, ptr);
        writable.write(Buffer.from(chunk));
      }
      writable.end();
      inputStream.close();
    } finally {
      zip.close();
    }
  });
};

/**
 * Get the size of a raw Android resource.
 */
rpc.exports.resourceLen = function (type: string, name: string): number {
  let result = -1;
  Java.perform(() => {
    const ActivityThread = Java.use("android.app.ActivityThread");
    const appContext =
      ActivityThread.currentApplication().getApplicationContext();
    const resources = appContext.getResources();
    const packageName = appContext.getPackageName();

    const resId: number = resources.getIdentifier(name, type, packageName);
    if (resId === 0) throw new Error(`Resource not found: ${type}/${name}`);

    const inputStream = resources.openRawResource(resId);
    try {
      result = inputStream.available();
    } finally {
      inputStream.close();
    }
  });
  return result;
};

/**
 * Stream a raw Android resource via frida-remote-stream.
 */
rpc.exports.pullResource = function (type: string, name: string) {
  Java.perform(() => {
    const ActivityThread = Java.use("android.app.ActivityThread");
    const appContext =
      ActivityThread.currentApplication().getApplicationContext();
    const resources = appContext.getResources();
    const packageName = appContext.getPackageName();

    const resId: number = resources.getIdentifier(name, type, packageName);
    if (resId === 0) throw new Error(`Resource not found: ${type}/${name}`);

    const inputStream = resources.openRawResource(resId);
    const buffer = Java.array(
      "byte",
      new Array(DUMP_CHUNK_SIZE).fill(0),
    ) as unknown as Java.Wrapper;
    const label = `${Process.id}:resource:${type}:${name}`;
    const controller = new RemoteStreamController();

    controller.events.on("send", ({ stanza, data }: Packet) => {
      send(
        {
          name: "+stream",
          payload: stanza,
        },
        data?.buffer as ArrayBuffer,
      );
    });

    function onStreamMessage(
      message: { payload: { [key: string]: string } },
      data: ArrayBuffer | null,
    ) {
      controller.receive({
        stanza: message.payload,
        data: data as unknown as Buffer<ArrayBufferLike>,
      });
      recv("+stream", onStreamMessage);
    }
    recv("+stream", onStreamMessage);

    const writable = controller.open(label, { meta: { type: "data" } });

    const env = Java.vm.getEnv();
    const bufHandle = (buffer as JavaHandle).$h;

    let len: number;
    while ((len = inputStream.read(buffer)) !== -1) {
      const ptr = env.getByteArrayElements(bufHandle);
      const chunk = ptr.readByteArray(len)!;
      env.releaseByteArrayElements(bufHandle, ptr);
      writable.write(Buffer.from(chunk));
    }
    writable.end();
    inputStream.close();
  });
};

const LC_ENCRYPTION_INFO = 0x21;
const LC_ENCRYPTION_INFO_64 = 0x2c;
const DUMP_CHUNK_SIZE = 1024 * 1024; // 1MB

function waitForAck() {
  recv("ack", () => {}).wait();
}

function sendChunk(data: ArrayBuffer) {
  send({ event: "data" }, data);
  waitForAck();
}

function streamFromDisk(
  path: string,
  offset: number,
  size: number,
  patch?: { offset: number; data: ArrayBuffer },
) {
  const fd = new File(path, "r");
  try {
    fd.seek(offset);
    let remaining = size;
    let filePos = offset;

    while (remaining > 0) {
      const toRead = Math.min(DUMP_CHUNK_SIZE, remaining);
      const chunk = fd.readBytes(toRead);

      if (patch && filePos <= patch.offset && patch.offset < filePos + toRead) {
        const patchOffset = patch.offset - filePos;
        const dst = new Uint8Array(chunk);
        const src = new Uint8Array(patch.data);
        for (let i = 0; i < src.length; i++) {
          dst[patchOffset + i] = src[i];
        }
      }

      sendChunk(chunk);
      remaining -= toRead;
      filePos += toRead;
    }
  } finally {
    fd.close();
  }
}

function streamFromMemory(base: NativePointer, offset: number, size: number) {
  let remaining = size;
  let p = base.add(offset);

  while (remaining > 0) {
    const toRead = Math.min(DUMP_CHUNK_SIZE, remaining);
    const chunk = p.readByteArray(toRead);
    if (!chunk) throw new Error(`failed to read memory at ${p}`);
    sendChunk(chunk);
    remaining -= toRead;
    p = p.add(toRead);
  }
}

rpc.exports.dumpMemory = function (address: string, size: number): void {
  try {
    if (!/^0x[0-9a-f]+$/i.test(address)) throw new Error("invalid memory address");
    if (!Number.isSafeInteger(size) || size < 1) throw new Error("invalid memory range size");
    const base = ptr(address), range = Process.findRangeByAddress(base);
    if (!range?.protection.includes("r")) throw new Error("memory range is not readable");
    const available = Number(range.base.add(range.size).sub(base).toString());
    if (size > available) throw new Error("memory range changed before capture");
    send({ event: "info", size });
    waitForAck();
    streamFromMemory(base, 0, size);
    send({ event: "end" });
  } catch (error) {
    send({ event: "error", message: String(error) });
  }
};

rpc.exports.dump = function (filePath: string): void {
  if (Process.platform !== "darwin") {
    send({ event: "error", message: "dump is only supported on iOS" });
    return;
  }

  let fileSize: number;
  try {
    fileSize = fs.statSync(filePath).size;
  } catch {
    send({ event: "error", message: `file not found: ${filePath}` });
    return;
  }

  const mod = Module.load(filePath);
  const macho = parseMachO(mod);
  const loadCommand = macho.loadCommands.find(
    (lc) => lc.cmd === LC_ENCRYPTION_INFO_64 || lc.cmd === LC_ENCRYPTION_INFO,
  );
  const encInfo = loadCommand ? readEncryptionInfo(loadCommand) : null;

  if (!encInfo || encInfo.cryptid === 0) {
    send({ event: "info", size: fileSize });
    waitForAck();
    streamFromDisk(filePath, 0, fileSize);
    send({ event: "end" });
    return;
  }

  const range = Process.findRangeByAddress(mod.base);
  if (!range?.file || !loadCommand) {
    send({
      event: "error",
      message: "failed to resolve memory range or encryption command",
    });
    return;
  }
  const fatOffset = range.file.offset;
  const encCmdOffset = loadCommand.ptr.sub(mod.base).toInt32();

  send({ event: "info", size: fileSize });
  waitForAck();

  // Phase A: disk [0, fatOffset+cryptoff) — with LC_ENCRYPTION_INFO patch
  const phaseASize = fatOffset + encInfo.cryptoff;
  if (phaseASize > 0) {
    const zeroPatch = new ArrayBuffer(12);
    streamFromDisk(filePath, 0, phaseASize, {
      offset: fatOffset + encCmdOffset + 8,
      data: zeroPatch,
    });
  }

  // Phase B: memory [mod.base+cryptoff, mod.base+cryptoff+cryptsize) — decrypted
  streamFromMemory(mod.base, encInfo.cryptoff, encInfo.cryptsize);

  // Phase C: disk [fatOffset+cryptoff+cryptsize, fileSize) — remainder
  const phaseCStart = fatOffset + encInfo.cryptoff + encInfo.cryptsize;
  const phaseCSize = fileSize - phaseCStart;
  if (phaseCSize > 0) {
    streamFromDisk(filePath, phaseCStart, phaseCSize);
  }

  send({ event: "end" });
};

/**
 * download a file via stream
 * @param path source path
 */

rpc.exports.pull = function (path: string, start = 0, end?: number) {
  const label = `${Process.id}:${path}`;
  const controller = new RemoteStreamController();
  controller.events.on("send", ({ stanza, data }: Packet) => {
    send(
      {
        name: "+stream",
        payload: stanza,
      },
      data?.buffer as ArrayBuffer,
    );
  });

  function onStreamMessage(
    message: { payload: { [key: string]: string } },
    data: ArrayBuffer | null,
  ) {
    controller.receive({
      stanza: message.payload,
      data: data as unknown as Buffer<ArrayBufferLike>,
    });
    recv("+stream", onStreamMessage);
  }

  recv("+stream", onStreamMessage);
  const input = createReadStream(path, { start, end, highWaterMark: 256 * 1024 });
  const output = controller.open(label, { meta: { type: "data" } });
  return new Promise<void>((resolve, reject) => {
    input.on("error", (error) => { output.destroy(); reject(error); });
    output.on("error", (error) => { input.destroy(); reject(error); });
    output.on("close", () => input.destroy());
    output.on("finish", resolve);
    input.pipe(output);
  });
};

function mkdirp(path: string) {
  if (ObjC.available) return objcMkdirp(path);
  else if (Java.available) return javaMkdirp(path);

  throw new Error("mkdirp is not supported on this platform");
}

/**
 * upload a file via stream
 * @param path destination path
 */
rpc.exports.push = function (dest: string) {
  const dir = path.dirname(dest);
  mkdirp(dir);

  const streams = new RemoteStreamController();

  streams.events.on("send", ({ stanza, data }: Packet) => {
    send(
      {
        name: "+stream",
        payload: stanza,
      },
      data?.buffer as ArrayBuffer,
    );
  });

  function onStreamMessage(
    message: { payload: Packet },
    data: ArrayBuffer | null,
  ) {
    const packet: Packet = {
      stanza: message.payload,
      data: data ? Buffer.from(data) : null,
    };
    streams.receive(packet);
    recv("+stream", onStreamMessage);
  }
  recv("+stream", onStreamMessage);

  streams.events.on("stream", (stream) =>
    stream.pipe(fs.createWriteStream(dest)),
  );
};
