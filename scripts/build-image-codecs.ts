import { execFileSync } from "node:child_process";
import { copyFile, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { need } from "./lib.ts";

const root = join(import.meta.dirname, "..");
const source = join(root, "externals", "image-codecs");
const output = join(root, "gui", "public", "image-codecs");
const rustc = execFileSync(
  need("rustup"),
  ["which", "--toolchain", "stable", "rustc"],
  { encoding: "utf8" },
).trim();

execFileSync(
  need("rustup"),
  [
    "run",
    "stable",
    "cargo",
    "build",
    "--locked",
    "--release",
    "--target",
    "wasm32-unknown-unknown",
  ],
  {
    cwd: source,
    stdio: "inherit",
    env: { ...process.env, RUSTC: rustc },
  },
);

await mkdir(output, { recursive: true });
await copyFile(
  join(source, "target", "wasm32-unknown-unknown", "release", "igf_image_codecs.wasm"),
  join(output, "codecs.wasm"),
);
await copyFile(join(source, "THIRD_PARTY.md"), join(output, "THIRD_PARTY.md"));
await copyFile(join(source, "LICENSE-APACHE"), join(output, "LICENSE-APACHE"));
await copyFile(join(source, "LICENSE-MIT"), join(output, "LICENSE-MIT"));
await writeFile(
  join(output, "version.json"),
  JSON.stringify({ astc: "astc-decode 0.3.1", lzfse: "lzfse_rust 0.2.1" }),
);
console.log(`Image codecs → ${output}`);
