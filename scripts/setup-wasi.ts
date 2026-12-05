import { existsSync } from "node:fs";
import { mkdir, writeFile, rm } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { join } from "node:path";

const root = join(import.meta.dirname, "..", "wasi");
const name = `wasi-sdk-29.0-${process.arch === "arm64" ? "arm64" : "x86_64"}-${process.platform === "darwin" ? "macos" : "linux"}`;
const sdk = process.env.WASI_SDK ?? join(root, name);
if (!existsSync(join(sdk, "bin", "clang++"))) {
  if (process.env.WASI_SDK) throw new Error(`WASI_SDK does not contain clang++: ${sdk}`);
  if (!["darwin", "linux"].includes(process.platform)) throw new Error("Build the WASM assets on macOS or Linux, or set WASI_SDK.");
  await mkdir(root, { recursive: true });
  const archive = join(root, `${name}.tar.gz`);
  const response = await fetch(`https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-29/${name}.tar.gz`);
  if (!response.ok) throw new Error(`WASI SDK download failed: ${response.status}`);
  await writeFile(archive, new Uint8Array(await response.arrayBuffer()));
  try { execFileSync("tar", ["-xzf", archive, "-C", root], { stdio: "inherit" }); }
  finally { await rm(archive, { force: true }); }
}
