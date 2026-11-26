import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import frida from "frida";

interface Options {
  version?: string;
  snapshots?: number;
  sample?: (index: number) => Promise<void>;
}

export async function inspect(pid: number, deviceId?: string, options: Options = {}) {
  const device = deviceId ? await frida.getDevice(deviceId) : await frida.getLocalDevice();
  const session = await device.attach(pid);
  let script;
  try {
    script = await session.createScript(
      await readFile(
        new URL(deviceId ? "../agent/dist/droid.js" : "../agent/dist/fruity.js", import.meta.url),
        "utf8",
      ),
    );
    await script.load();
    const call = async (method: string, args: unknown[] = []) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          script!.exports.invoke("il2cpp", method, args),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error(`IL2CPP ${method} timed out after 30s`)), 30000);
          }),
        ]);
      } finally { clearTimeout(timer); }
    };
    assert.equal(await call("available"), true);
    if (options.version) {
      try { await call("info"); }
      catch (error) {
        if (!String(error).includes("Unity version")) throw error;
        await call("configure", [options.version]);
      }
    }
    const runtime = await call("info");
    const assemblies = await call("assemblies");
    assert.ok(assemblies.length > 0);
    console.log("Assemblies:", assemblies.map((assembly: { name: string }) => assembly.name).join(", "));
    const game = assemblies.find((assembly: { name: string }) => /Assembly-CSharp|Decantra/.test(assembly.name));
    assert.ok(game, "Game assembly not found");
    const classes = await call("classes", [game.name]);
    assert.ok(classes.length > 0);
    const detail = await call("classDetail", [
      "UnityEngine.CoreModule",
      "UnityEngine.GameObject",
    ]);
    assert.ok(
      detail.methods.some(
        (method: { address: string }) => method.address !== "0x0",
      ),
    );
    const statics = await call("statics", ["mscorlib", "System.String"]);
    assert.ok(
      statics.some(
        (field: { name: string; error?: string }) =>
          field.name === "Empty" && !field.error,
      ),
    );
    const captures = [];
    for (let i = 0; i < (options.snapshots ?? 0); i++) {
      const before = await call("gcStats");
      const start = performance.now();
      const snapshot = await call("instances", ["UnityEngine.CoreModule", "UnityEngine.GameObject", 32]);
      const durationMs = performance.now() - start;
      assert.ok(snapshot.total >= snapshot.objects.length);
      assert.ok(snapshot.objects.length <= 32);
      const after = await call("gcStats");
      assert.equal((await call("assemblies")).length, assemblies.length);
      captures.push({ durationMs, before, after, total: snapshot.total, shown: snapshot.objects.length });
      await options.sample?.(i);
      console.log(`Capture ${i + 1}: ${snapshot.total} objects, ${Math.round(durationMs)}ms`);
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
    const again = await call("assemblies");
    assert.equal(again.length, assemblies.length);
    return { runtime, assemblies, gameClasses: classes, statics, captures };
  } finally {
    try {
      await script?.unload();
    } finally {
      await session.detach();
    }
  }
}
