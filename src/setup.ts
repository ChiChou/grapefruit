import { existsSync } from "node:fs";
import { cp, mkdir, readdir } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";

export async function run(argv: string[]) {
  const { values, positionals } = parseArgs({
    args: argv,
    options: {
      agent: { type: "string", default: "claude" },
      global: { type: "boolean" },
      list: { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
    allowPositionals: true,
  });
  if (values.help) {
    console.log("igf setup [SKILL ...] [--agent claude|codex] [--global] [--list]\nInstalls bundled skills in the current project. Use --global for your home directory.");
    return;
  }
  if (values.agent !== "claude" && values.agent !== "codex") {
    throw new Error("--agent must be claude or codex");
  }
  const source = join(process.env.IGF_ASSETS_DIR ?? join(import.meta.dirname, ".."), "skills");
  const names: string[] = [];
  for (const entry of await readdir(source, { withFileTypes: true })) {
    if (entry.isDirectory() && existsSync(join(source, entry.name, "SKILL.md"))) {
      names.push(entry.name);
    }
  }
  names.sort();
  if (!names.length) throw new Error("No bundled skills found");
  if (values.list) {
    console.log(names.join("\n"));
    return;
  }
  const selected = positionals.length ? [...new Set(positionals)] : names;
  for (const name of selected) {
    if (!names.includes(name)) throw new Error(`Unknown skill: ${name}. Available: ${names.join(", ")}`);
  }
  const target = join(values.global ? homedir() : process.cwd(), values.agent === "codex" ? ".agents" : ".claude", "skills");
  await mkdir(target, { recursive: true });
  for (const name of selected) {
    await cp(join(source, name), join(target, name), { recursive: true });
    console.log(join(target, name));
  }
}
