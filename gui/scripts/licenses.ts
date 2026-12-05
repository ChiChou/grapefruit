import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "../..");
const libraries = [
  { name: "LIEF", engine: "lief", license: "Apache-2.0", url: "https://github.com/lief-project/LIEF", description: "ELF and Mach-O metadata and security analysis", files: ["LICENSE-LIEF", "NOTICE"] },
  { name: "DDC", engine: "ddc", license: "MIT", url: "https://github.com/ejfkdev/ddc", description: "DEX parsing, Dalvik disassembly and Java decompilation", files: ["LICENSE"] },
  { name: "Kuna", engine: "kuna", license: "Apache-2.0", url: "https://github.com/noelo-Lab/kuna", description: "Native decompilation and SLEIGH processor specifications", files: ["LICENSE", "NOTICE"] },
  { name: "hermes-decomp", engine: "hermes", license: "MIT", url: "https://github.com/SymbioticSec/hermes-decomp", description: "Hermes bytecode analysis and JavaScript decompilation", files: ["LICENSE"] },
  { name: "dae", engine: "flutter", license: "MIT", url: "https://github.com/ejfkdev/dae", description: "Flutter AOT snapshot analysis", files: ["LICENSE"] },
  { name: "Exarmo", engine: "disasm", license: "Apache-2.0", url: "https://github.com/Vector35/exarmo", description: "ARM64 instruction decoding", files: ["LICENSE-exarmo"] },
  { name: "ASTC decoder", engine: "image-codecs", license: "Apache-2.0", url: "https://github.com/wwylele/astc-decode", description: "ASTC texture decoding", files: ["THIRD_PARTY.md", "LICENSE-APACHE"] },
  { name: "LZFSE", engine: "image-codecs", license: "MIT", url: "https://github.com/shampoofactory/lzfse_rust", description: "LZFSE and LZVN decompression", files: ["THIRD_PARTY.md", "LICENSE-MIT"] },
];

export async function licenses() {
  const warnings: string[] = [];
  const entries = await Promise.all(libraries.map(async ({ engine, files, ...library }) => {
    const dir = join(root, "gui/public", engine);
    const metadata = JSON.parse(await readFile(join(dir, "version.json"), "utf8").catch(() => "{}"));
    const notices = await Promise.all(files.map(async (name) => {
      const text = await readFile(join(dir, name), "utf8").catch(() => "");
      if (!text) warnings.push(`Notice unavailable: ${library.name} / ${name}`);
      return { name, text };
    }));
    return { ...library, version: metadata.commit?.slice(0, 7) ?? metadata.version ?? "", scope: [library.description], notices: notices.filter((notice) => notice.text) };
  }));
  return { entries, warnings, credits: await readFile(join(root, "docs/oss.md"), "utf8") };
}
