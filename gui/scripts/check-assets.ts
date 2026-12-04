import { access } from "node:fs/promises";
import { resolve } from "node:path";

const root = process.argv[2] ? resolve(process.argv[2]) : resolve(import.meta.dirname, "..", "public");
for (const file of [
  "flutter/flutter.wasm",
  "flutter/LICENSE",
  "hermes/hermes.wasm",
  "hermes/LICENSE",
  "lief/lief.wasm",
  "lief/LICENSE-LIEF",
  "lief/NOTICE",
  "disasm/disasm.wasm",
  "disasm/LICENSE-exarmo",
  "kuna/kuna.wasm",
  "kuna/specs.json",
  "kuna/LICENSE",
  "kuna/NOTICE",
  "ddc/ddc.wasm",
  "ddc/LICENSE",
  "image-codecs/codecs.wasm",
  "image-codecs/THIRD_PARTY.md",
  "image-codecs/LICENSE-APACHE",
  "image-codecs/LICENSE-MIT",
]) {
  await access(resolve(root, file)).catch(() => {
    throw new Error(`Missing ${file}. Run npm run setup at the repository root, then rebuild the GUI.`);
  });
}
