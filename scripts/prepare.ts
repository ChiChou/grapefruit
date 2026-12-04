import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { npm } from "./lib.ts";

const root = join(import.meta.dirname, "..");

function run(cmd: string[], cwd = root) {
  const [command, ...args] = cmd;
  const result = spawnSync(command, args, {
    cwd,
    stdio: "inherit",
    shell: false,
  });

  if (result.error) throw result.error;
  if (result.status) {
    throw new Error(`${cmd.join(" ")} exited with code ${result.status}`);
  }
}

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
run(["git", "submodule", "update", "--init", "--recursive"]);

// all workspace dependencies
run(npm("install"));
prebuild("frida");
prebuild("frida16");
run(npm("install"), join(root, "agent"));
run(npm("install", "--ignore-scripts"), join(root, "gui"));

run([process.execPath, "scripts/signatures.ts"]);
run([process.execPath, "scripts/build-disasm.ts"]);
run([process.execPath, "scripts/build-kuna.ts"]);
run([process.execPath, "scripts/build-ddc.ts"]);
run([process.execPath, "scripts/build-image-codecs.ts"]);

// Remaining DEX analysis runtime
run([process.execPath, "scripts/build-r2-wasm.ts"]);
run([process.execPath, "scripts/build-lief.ts"]);
run([process.execPath, "scripts/build-hermes.ts"]);
run([process.execPath, "scripts/build-flutter.ts"]);

run(npm("run", "build"), join(root, "gui"));
