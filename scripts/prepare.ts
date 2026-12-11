import { join } from "node:path";
import { npm, run } from "./lib.ts";

const root = join(import.meta.dirname, "..");

function prebuild(pkg: string) {
  run(
    [
      process.execPath,
      join(root, "node_modules", "prebuild-install", "bin.js"),
      "-r",
      "napi",
    ],
    join(root, "node_modules", pkg),
  );
}

// ensure submodules are initialized
run(["git", "submodule", "update", "--init", "--recursive"], root);

// all workspace dependencies
run(npm("install"), root);
prebuild("frida");
prebuild("frida16");
run(npm("install"), join(root, "agent"));
run(npm("install", "--ignore-scripts"), join(root, "gui"));

for (const script of [
  "signatures.ts",
  "build-disasm.ts",
  "build-kuna.ts",
  "build-ddc.ts",
  "build-image-codecs.ts",
  "setup-wasi.ts",
  "build-lief.ts",
  "build-hermes.ts",
  "build-flutter.ts",
]) {
  run([process.execPath, `scripts/${script}`], root);
}

run(npm("run", "build"), join(root, "gui"));
