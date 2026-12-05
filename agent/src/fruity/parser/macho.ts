import { collect } from "../../common/checksec/collect.js";
const MH_MAGIC_64 = 0xfeedfacf;
const MH_CIGAM_64 = 0xcffaedfe;
const MH_MAGIC = 0xfeedface;
const MH_CIGAM = 0xcefaedfe;

const cm = new CModule(`
  #include <stdint.h>
  #include <stddef.h>

  typedef struct {
    uint32_t magic;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
  } mach_header;

  typedef struct {
    uint32_t magic;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
  } mach_header_64;

  typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
  } load_command;

  typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t cryptoff;
    uint32_t cryptsize;
    uint32_t cryptid;
    uint32_t pad;
  } encryption_info_command_64;

  typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t path_offset;
  } rpath_command;

  const uint32_t sizeof_mach_header_64    = sizeof(mach_header_64);

  const uint32_t off_mh64_cpusubtype      = offsetof(mach_header_64, cpusubtype);
  const uint32_t off_mh64_filetype        = offsetof(mach_header_64, filetype);
  const uint32_t off_mh64_ncmds           = offsetof(mach_header_64, ncmds);
  const uint32_t off_mh64_flags           = offsetof(mach_header_64, flags);

  const uint32_t off_lc_cmd               = offsetof(load_command, cmd);
  const uint32_t off_lc_cmdsize           = offsetof(load_command, cmdsize);

  const uint32_t off_enc_cryptoff         = offsetof(encryption_info_command_64, cryptoff);
  const uint32_t off_enc_cryptsize        = offsetof(encryption_info_command_64, cryptsize);
  const uint32_t off_enc_cryptid          = offsetof(encryption_info_command_64, cryptid);
  const uint32_t off_rpath_path_offset    = offsetof(rpath_command, path_offset);
`);

const cmExports = cm as Record<string, NativePointer>;

function C(name: string): number {
  return cmExports[name].readU32();
}

export interface LoadCommand {
  cmd: number;
  cmdsize: number;
  ptr: NativePointer;
}

export interface MachOParsed {
  cpusubtype: number;
  fileType: number;
  flags: number;
  segments?: { name: string; permissions: string }[];
  loadCommands: LoadCommand[];
  sections?: ModuleSectionDetails[];
  symbols?: ModuleSymbolDetails[];
  exports?: ModuleExportDetails[];
  imports?: ModuleImportDetails[];
  errors: string[];
}

export function parseMachO(mod: Module): MachOParsed {
  const base = mod.base;
  const magic = base.readU32();

  if (magic === MH_CIGAM_64 || magic === MH_CIGAM)
    throw new Error("Big-endian system is not supported");
  if (magic === MH_MAGIC) throw new Error("32-bit Mach-O is not supported");
  if (magic !== MH_MAGIC_64) throw new Error("Not a Mach-O file");

  const cpusubtype = base.add(C("off_mh64_cpusubtype")).readU32();
  const fileType = base.add(C("off_mh64_filetype")).readU32();
  const ncmds = base.add(C("off_mh64_ncmds")).readU32();
  const flags = base.add(C("off_mh64_flags")).readU32();

  const loadCommands = parseLoadCommands(
    base.add(C("sizeof_mach_header_64")),
    ncmds,
    base.add(20).readU32(),
  );

  const errors: string[] = [];
  const read = collect(errors);
  const segments = read("segments", () => loadCommands.filter((c) => c.cmd === 0x19).map((c) => {
    if (c.cmdsize < 72) throw new Error("Truncated segment command");
    const flags = c.ptr.add(60).readU32();
    return { name: c.ptr.add(8).readUtf8String(16)?.replace(/\0.*$/, "") ?? "", permissions: `${flags & 1 ? "r" : "-"}${flags & 2 ? "w" : "-"}${flags & 4 ? "x" : "-"}` };
  }));
  const sections = read("sections", () => mod.enumerateSections());
  const symbols = read("symbols", () => mod.enumerateSymbols());
  const exports = read("exports", () => mod.enumerateExports());
  const imports = read("imports", () => mod.enumerateImports());

  return {
    cpusubtype,
    fileType,
    flags,
    loadCommands,
    sections,
    segments,
    symbols,
    exports,
    imports,
    errors,
  };
}

function parseLoadCommands(start: NativePointer, ncmds: number, size: number): LoadCommand[] {
  if (ncmds > 65536 || size > 32 * 1024 * 1024) throw new Error("Invalid load command table");
  let offset = 0;
  const commands: LoadCommand[] = [];
  let p = start;
  for (let i = 0; i < ncmds; i++) {
    if (offset + 8 > size) throw new Error("Truncated load command");
    const cmd = p.add(C("off_lc_cmd")).readU32();
    const cmdsize = p.add(C("off_lc_cmdsize")).readU32();
    if (cmdsize < 8 || cmdsize % 4 !== 0 || cmdsize > size - offset) throw new Error("Invalid load command size");
    commands.push({ cmd, cmdsize, ptr: p });
    offset += cmdsize;
    p = p.add(cmdsize);
  }
  return commands;
}

export interface EncryptionInfo {
  cryptoff: number;
  cryptsize: number;
  cryptid: number;
}

export function readEncryptionInfo(lc: LoadCommand): EncryptionInfo {
  if (lc.cmdsize < 20) throw new Error("Truncated encryption command");
  return {
    cryptoff: lc.ptr.add(C("off_enc_cryptoff")).readU32(),
    cryptsize: lc.ptr.add(C("off_enc_cryptsize")).readU32(),
    cryptid: lc.ptr.add(C("off_enc_cryptid")).readU32(),
  };
}

export function readRpath(lc: LoadCommand): string {
  if (lc.cmdsize < 12) throw new Error("Truncated RPATH command");
  const offset = lc.ptr.add(C("off_rpath_path_offset")).readU32();
  if (offset < 12 || offset >= lc.cmdsize) throw new Error("Invalid RPATH offset");
  const rpath = lc.ptr.add(offset).readUtf8String(lc.cmdsize - offset) ?? "";
  return rpath.replace(/\0.*$/, "");
}
