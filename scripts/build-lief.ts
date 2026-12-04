import { existsSync } from "node:fs";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";
import { need } from "./lib.ts";

const root = resolve(import.meta.dirname, "..");
const cache = join(root, ".lief");
const source = join(cache, "source");
const build = join(cache, "build");
const output = join(root, "gui", "public", "lief");
const commit = "d05b3499b6934137e917c009a4df0a9dc8cb11c5";
const sdkName = `wasi-sdk-29.0-${process.arch === "arm64" ? "arm64" : "x86_64"}-${process.platform === "darwin" ? "macos" : "linux"}`;
const sdk = process.env.WASI_SDK ?? join(root, "wasi", sdkName);
if (!existsSync(join(sdk, "bin", "clang++"))) throw new Error("WASI SDK 29 is required to build LIEF. Set WASI_SDK to its directory.");
function run(args: string[], cwd = root) {
  execFileSync(args[0], args.slice(1), { cwd, stdio: "inherit" });
}
await mkdir(cache, { recursive: true });
if (!existsSync(join(source, ".git"))) run([need("git"), "clone", "--no-checkout", "--filter=blob:none", "https://github.com/lief-project/LIEF.git", source]);
const head = execFileSync(need("git"), ["rev-parse", "HEAD"], { cwd: source, encoding: "utf8" }).trim();
if (head !== commit) {
  run([need("git"), "fetch", "--depth", "1", "origin", commit], source);
  run([need("git"), "checkout", "--detach", commit], source);
}
async function append(path: string, marker: string, value: string) {
  const content = await readFile(path, "utf8");
  if (!content.includes(marker)) await writeFile(path, content + value);
}
await append(join(source, "config", "mbedtls", "config.h"), "#undef MBEDTLS_NET_C", `
#if defined(__wasi__)
#undef MBEDTLS_NET_C
#undef MBEDTLS_TIMING_C
#endif
`);
await append(join(source, "config", "mbedtls", "psa_config.h"), "#define MBEDTLS_PSA_DRIVER_GET_ENTROPY", `
#if defined(__wasi__)
#undef MBEDTLS_HAVE_TIME
#undef MBEDTLS_HAVE_TIME_DATE
#undef MBEDTLS_PSA_BUILTIN_GET_ENTROPY
#define MBEDTLS_PSA_DRIVER_GET_ENTROPY
#endif
`);
run([need("cmake"), "-S", source, "-B", build, "-G", "Ninja",
  `-DCMAKE_TOOLCHAIN_FILE=${join(sdk, "share", "cmake", "wasi-sdk.cmake")}`,
  "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_CXX_FLAGS=-D_WASI_EMULATED_MMAN -D_WASI_EMULATED_SIGNAL -D_WASI_EMULATED_PROCESS_CLOCKS",
  ...["EXAMPLES", "TESTS", "C_API", "PE", "COFF", "DEX", "OAT", "VDEX", "ART", "LOGGING", "INSTALL", "USE_CCACHE"].map((option) => `-DLIEF_${option}=OFF`),
  "-DLIEF_ENABLE_JSON=ON",
]);
run([need("cmake"), "--build", build, "-j", process.env.BUILD_JOBS ?? "4"]);
await mkdir(output, { recursive: true });
run([join(sdk, "bin", "clang++"), "-std=c++23", "-O2", "-fno-exceptions", "-DLIEF_STATIC", "-DJSON_NOEXCEPTION",
  `-I${join(source, "include")}`, `-I${join(build, "include")}`, `-I${join(build, "_deps", "lief_libjson-src")}`,
  join(root, "externals", "lief", "main.cpp"), join(build, "libLIEF.a"),
  "-lwasi-emulated-mman", "-lwasi-emulated-signal", "-lwasi-emulated-process-clocks",
  "-Wl,-z,stack-size=8388608", "-Wl,--max-memory=1073741824", "-o", join(output, "lief.wasm"),
]);
await copyFile(join(source, "LICENSE"), join(output, "LICENSE-LIEF"));
await writeFile(join(output, "version.json"), JSON.stringify({ version: "1.0.0", commit, edition: "standard" }));
const notices: string[] = [];
for (const [name, path] of [
  ["utfcpp", "lief_utfcpp-src/LICENSE"],
  ["mbedTLS", "lief_mbedtls-src/LICENSE"],
  ["TF-PSA-Crypto", "lief_mbedtls-src/tf-psa-crypto/LICENSE"],
  ["frozen", "lief_frozen-src/LICENSE"],
  ["spdlog", "lief_spdlog_project-src/LICENSE"],
  ["expected", "lief_expected-src/COPYING"],
]) notices.push(`${name}\n${await readFile(join(build, "_deps", path), "utf8")}`);
const jsonHeader = await readFile(join(build, "_deps", "lief_libjson-src", "json.hpp"), "utf8");
notices.push(`nlohmann/json\n${jsonHeader.slice(0, jsonHeader.indexOf("#ifndef"))}\n${await readFile(join(root, "externals/lief/licenses/nlohmann-json.txt"), "utf8")}`);
const spanHeader = await readFile(join(build, "_deps", "lief_span-src", "span.hpp"), "utf8");
notices.push(`tcb/span\n${spanHeader.slice(0, spanHeader.indexOf("#ifndef"))}\n${await readFile(join(root, "externals/lief/licenses/boost.txt"), "utf8")}`);
await writeFile(join(output, "NOTICE"), notices.join("\n\n"));
