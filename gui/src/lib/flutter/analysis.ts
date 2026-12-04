import { execute } from "./client";
import { inspect } from "../lief/client";
import { open as native } from "../analysis/native";
import { address } from "../analysis/model";
import type { Analysis, File, Item } from "../analysis/types";

interface Snapshot {
  functions: { offset: number; size: number; name: string; library: string; class: string }[];
  classes: Record<string, string>;
  strings: { id: number; value: string }[];
  fields: { class: string; name: string; offset: number; source: string }[];
  pool: { index: number; offset: number; kind: string; value: string | null; description: string }[];
  fingerprint: { hash: string; features: string; kind: number } | null;
  exactVersion: boolean;
  warnings: string[];
}

export async function open(file: File, signal: AbortSignal, names: Record<string, string>): Promise<Analysis> {
  const [image, snapshot] = await Promise.all([inspect(file.data, signal), execute<Snapshot>(file.data, "inspect", signal)]);
  const types = new Map<string, Item>();
  const libraries = new Map<string, Item>();
  const recovered = snapshot.functions.flatMap((fn) => {
    const section = image.sections.find((s) => s.permissions.includes("x") && fn.offset >= s.offset && fn.offset < s.offset + s.file_size);
    if (!section) return [];
    const addr = Number(section.address) + fn.offset - section.offset;
    if (!Number.isSafeInteger(addr)) return [];
    const id = address(addr);
    const size = Math.min(fn.size, section.offset + section.file_size - fn.offset);
    const member: Item = { id, address: addr, name: names[id] ?? `${fn.class}.${fn.name}`, size, detail: fn.library };
    const key = `${fn.library}:${fn.class}`;
    if (!types.has(key)) types.set(key, { id: key, name: fn.class, detail: fn.library, members: [] });
    types.get(key)!.members!.push(member);
    if (!libraries.has(fn.library)) libraries.set(fn.library, { id: fn.library, name: fn.library, members: [] });
    libraries.get(fn.library)!.members!.push(member);
    return [{ name: member.name, address: id, size, library: fn.library }];
  });
  if (!recovered.length) throw new Error("No Dart function ranges map to executable sections");
  const recoveredAddresses = new Set(recovered.map((fn) => fn.address));
  image.functions = [...recovered, ...image.functions.filter((fn) => !recoveredAddresses.has(fn.address))];
  const analysis = await native(file, signal, names, image);
  const counts = new Map<string, number>();
  for (const type of types.values()) counts.set(type.name, (counts.get(type.name) ?? 0) + 1);
  const fields = new Map<string, Snapshot["fields"]>();
  for (const field of snapshot.fields) {
    const list = fields.get(field.class) ?? [];
    list.push(field);
    fields.set(field.class, list);
  }
  for (const type of types.values()) {
    type.properties = { Library: type.detail ?? "", Class: type.name, Methods: type.members!.length };
    // Field recovery identifies owners by class name; ambiguous names are omitted.
    if (counts.get(type.name) === 1) type.fields = fields.get(type.name);
  }
  for (const library of libraries.values()) library.properties = { Library: library.name, Methods: library.members!.length };
  return {
    ...analysis,
    info: { ...analysis.info, runtime: "Flutter AOT", snapshot: snapshot.fingerprint, exactVersion: snapshot.exactVersion, warnings: snapshot.warnings, recoveredClasses: Object.keys(snapshot.classes).length },
    lists: {
      ...analysis.lists,
      types: [...types.values()].sort((a, b) => a.name.localeCompare(b.name)),
      libraries: [...libraries.values()],
      strings: snapshot.strings.map((s, i) => ({ id: `dart-string:${i}`, name: s.value, detail: `Object #${s.id}` })),
      pool: snapshot.pool.map((entry) => ({ id: String(entry.index), name: `pp+${address(entry.offset)} ${entry.description.split("\n")[0]}`, detail: entry.description,
        properties: { Slot: entry.index, "Pool offset": address(entry.offset), Kind: entry.kind, Value: entry.value ?? "—" } })),
    },
  };
}
