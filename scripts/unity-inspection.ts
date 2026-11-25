import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import frida from "frida";

export async function inspect(pid: number) {
  const device = await frida.getLocalDevice();
  const session = await device.attach(pid);
  let script;
  try {
    script = await session.createScript(
      await readFile(
        new URL("../agent/dist/fruity.js", import.meta.url),
        "utf8",
      ),
    );
    await script.load();
    const call = (method: string, args: unknown[] = []) =>
      script!.exports.invoke("il2cpp", method, args);
    assert.equal(await call("available"), true);
    const runtime = await call("info");
    const assemblies = await call("assemblies");
    assert.ok(assemblies.length > 0);
    const classes = await call("classes", ["Assembly-CSharp"]);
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
    const instances = await call("instances", [
      "UnityEngine.CoreModule",
      "UnityEngine.GameObject",
      16,
    ]);
    assert.ok(instances.total > 0);
    assert.ok(instances.objects.length <= 16);
    const again = await call("assemblies");
    assert.equal(again.length, assemblies.length);
    return { runtime, assemblies, gameClasses: classes, statics, instances };
  } finally {
    try {
      await script?.unload();
    } finally {
      await session.detach();
    }
  }
}
