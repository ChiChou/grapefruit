import { parseMachO, readEncryptionInfo, readRpath } from "../../parser/macho.js";
import { evaluate, type Result, type Facts } from "../../../common/checksec/index.js";
export type MachOResult = Result;

export default function checksec(mod: Module): Result {
  const macho = parseMachO(mod);
  const errors = macho.errors;
  const types: Record<number, string> = { 0x1d: "CODE_SIGNATURE", 0x21: "ENCRYPTION_INFO", 0x2c: "ENCRYPTION_INFO_64", 0x8000001c: "RPATH" };
  let commandError = false;
  const commands: NonNullable<Facts["commands"]> = [];
  for (const lc of macho.loadCommands) {
    try {
      commands.push({ type: types[lc.cmd] ?? String(lc.cmd),
        path: lc.cmd === 0x8000001c ? readRpath(lc) : undefined,
        cryptId: lc.cmd === 0x21 || lc.cmd === 0x2c ? readEncryptionInfo(lc).cryptid : undefined });
    } catch (error) { commandError = true; errors.push(`Load command ${lc.cmd}: ${String(error)}`); }
  }
  // Frida names have already had the Mach-O ABI prefix removed.
  const symbols = (values?: { name: string }[]) => values?.map((s) => ({ name: `_${s.name}` }));
  return evaluate({ format: "Mach-O", source: "memory", arch: Process.arch,
    fileType: ({ 2: "EXECUTE", 6: "DYLIB", 8: "BUNDLE" } as Record<number, string>)[macho.fileType] ?? String(macho.fileType),
    subtype: macho.cpusubtype, flags: macho.flags,
    imports: symbols(macho.imports), symbols: symbols(macho.symbols), exports: symbols(macho.exports),
    segments: macho.segments, sections: macho.sections?.map((s) => s.name), commands: commandError ? undefined : commands, errors,
  });
}
