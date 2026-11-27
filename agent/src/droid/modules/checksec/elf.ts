// this implementation is inspired by checksec.sh project
// https://github.com/slimm609/checksec?tab=License-1-ov-file

// The BSD License (http://www.opensource.org/licenses/bsd-license.php)
// specifies the terms and conditions of use for checksec.sh:
// Copyright (c) 2014-2022, Brian Davis
// Copyright (c) 2013, Robin David
// Copyright (c) 2009-2011, Tobias Klein
// All rights reserved.
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//   * Redistributions of source code must retain the above copyright
//     notice, this list of conditions and the following disclaimer.
//   * Redistributions in binary form must reproduce the above copyright
//     notice, this list of conditions and the following disclaimer in
//     the documentation and/or other materials provided with the
//     distribution.
//   * Neither the name of Tobias Klein nor the name of trapkit.de may be
//     used to endorse or promote products derived from this software
//     without specific prior written permission.
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
// COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
// BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
// OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
// AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
// DAMAGE.

import { parseELF, type ELFParsed } from "../../parser/elf.js";

// Used by ELF checksec
export interface ELFResult {
  relro: "full" | "partial" | "none";
  nx: boolean;
  pie: boolean | "rel";
  canary: boolean;
  rpath: boolean;
  runpath: boolean;
  stripped: boolean;
  fortify: { fortified: number; fortifiable: number };
  safeStack: boolean;
  cfi: ELFCFI;
}

export interface ELFCFI {
  clang: "none" | "single" | "multi";
  shstk?: boolean;
  ibt?: boolean;
  pac?: boolean;
  bti?: boolean;
}

// e_type
const ET_REL = 1;
const ET_DYN = 3;

// e_machine
const EM_X86_64 = 62;
const EM_AARCH64 = 183;

// p_type
const PT_NOTE = 4;
const PT_GNU_STACK = 0x6474e551;
const PT_GNU_RELRO = 0x6474e552;

// p_flags
const PF_X = 0x1;

// d_tag
const DT_RPATH = 15;
const DT_BIND_NOW = 24;
const DT_RUNPATH = 29;
const DT_FLAGS = 30;
const DT_FLAGS_1 = 0x6ffffffb;

// d_flags
const DF_BIND_NOW = 0x8;
const DF_1_NOW = 0x1;

// GNU property note types
const NT_GNU_PROPERTY_TYPE_0 = 5;
const GNU_PROPERTY_X86_FEATURE_1_AND = 0xc0000002;
const GNU_PROPERTY_X86_FEATURE_1_IBT = 1;
const GNU_PROPERTY_X86_FEATURE_1_SHSTK = 2;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xc0000000;
const GNU_PROPERTY_AARCH64_FEATURE_1_BTI = 1;
const GNU_PROPERTY_AARCH64_FEATURE_1_PAC = 2;

function dynValues(elf: ELFParsed, tag: number): number[] {
  return elf.dyn.filter((e) => e.tag === tag).map((e) => e.val);
}

function hasSymbol(elf: ELFParsed, prefix: string): boolean {
  for (const s of elf.symbols) {
    if (s.name.startsWith(prefix)) return true;
  }
  for (const s of elf.imports) {
    if (s.name.startsWith(prefix)) return true;
  }
  return false;
}

function checkRelro(elf: ELFParsed): ELFResult["relro"] {
  const hasRelroSeg = elf.phdrs.some((p) => p.type === PT_GNU_RELRO);
  if (!hasRelroSeg) return "none";

  const bind = dynValues(elf, DT_BIND_NOW);
  const flags = dynValues(elf, DT_FLAGS);
  const flags1 = dynValues(elf, DT_FLAGS_1);

  const bindNow =
    bind.length > 0 ||
    (flags.length > 0 && (flags[0] & DF_BIND_NOW) !== 0) ||
    (flags1.length > 0 && (flags1[0] & DF_1_NOW) !== 0);

  return bindNow ? "full" : "partial";
}

function checkNX(elf: ELFParsed): boolean {
  for (const ph of elf.phdrs) {
    if (ph.type === PT_GNU_STACK) return (ph.flags & PF_X) === 0;
  }
  return false;
}

function checkPIE(elf: ELFParsed): boolean | "rel" {
  if (elf.eType === ET_DYN) return true;
  if (elf.eType === ET_REL) return "rel";
  return false;
}

function checkFortify(elf: ELFParsed): {
  fortified: number;
  fortifiable: number;
} {
  const FORTIFY_BASE = [
    "memcpy",
    "memmove",
    "mempcpy",
    "memset",
    "stpcpy",
    "stpncpy",
    "strcat",
    "strcpy",
    "strncat",
    "strncpy",
    "snprintf",
    "sprintf",
    "vsnprintf",
    "vsprintf",
    "fprintf",
    "printf",
    "vfprintf",
    "vprintf",
  ];
  const FORTIFY_CHK = FORTIFY_BASE.map((n) => `__${n}_chk`);

  let fortified = 0;
  let fortifiable = 0;
  for (const chkName of FORTIFY_CHK) {
    if (elf.names.has(chkName)) fortified++;
  }
  for (let i = 0; i < FORTIFY_BASE.length; i++) {
    if (elf.names.has(FORTIFY_BASE[i]) || elf.names.has(FORTIFY_CHK[i])) {
      fortifiable++;
    }
  }
  return { fortified, fortifiable };
}

function checkCFI(elf: ELFParsed): ELFCFI {
  const result: ELFCFI = { clang: "none" };

  // Program headers describe mapped addresses; section/file offsets may differ.
  const align = (size: number, boundary: number) => Math.ceil(size / boundary) * boundary;
  for (const ph of elf.phdrs) {
    if (ph.type !== PT_NOTE) continue;
    const size = ph.filesz.toNumber();
    if (!Number.isSafeInteger(size) || size > 1024 * 1024) {
      throw new Error("Invalid ELF note segment size");
    }
    const base = elf.bias.add(ph.vaddr);
    for (let off = 0; off + 12 <= size;) {
      const namesz = base.add(off).readU32();
      const descsz = base.add(off + 4).readU32();
      const type = base.add(off + 8).readU32();
      const start = off + 12 + align(namesz, 4);
      const end = start + align(descsz, 4);
      if (end > size) throw new Error("Truncated ELF note");
      if (type === NT_GNU_PROPERTY_TYPE_0 && namesz === 4 &&
          base.add(off + 12).readU32() === 0x00554e47) {
        const limit = start + descsz;
        for (let pos = start; pos + 8 <= limit;) {
          const kind = base.add(pos).readU32();
          const length = base.add(pos + 4).readU32();
          pos += 8;
          if (length > limit - pos) throw new Error("Truncated ELF GNU property");
          if (length === 4) {
            const bits = base.add(pos).readU32();
            if (elf.eMachine === EM_X86_64 && kind === GNU_PROPERTY_X86_FEATURE_1_AND) {
              result.ibt = (bits & GNU_PROPERTY_X86_FEATURE_1_IBT) !== 0;
              result.shstk = (bits & GNU_PROPERTY_X86_FEATURE_1_SHSTK) !== 0;
            } else if (elf.eMachine === EM_AARCH64 && kind === GNU_PROPERTY_AARCH64_FEATURE_1_AND) {
              result.bti = (bits & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) !== 0;
              result.pac = (bits & GNU_PROPERTY_AARCH64_FEATURE_1_PAC) !== 0;
            }
          }
          pos += align(length, elf.is64 ? 8 : 4);
        }
      }
      off = end;
    }
  }

  // Clang CFI detection
  for (const e of elf.exports) {
    if (e.name === "__cfi_check") {
      result.clang = "multi";
      return result;
    }
  }

  const CFINames = new Set([
    "__CFI_check",
    "__CFI_slowpath",
    "__CFI_slowpath_diag",
    "__CFI_fail",
    "__CFI_check_fail",
  ]);
  for (const s of elf.symbols) {
    if (s.section === undefined) continue;
    if (CFINames.has(s.name)) {
      result.clang = "single";
      break;
    }
  }

  return result;
}

export default function checksec(mod: Module): ELFResult {
  const elf = parseELF(mod);
  return {
    relro: checkRelro(elf),
    canary:
      hasSymbol(elf, "__stack_chk_fail") || hasSymbol(elf, "__stack_chk_guard"),
    nx: checkNX(elf),
    pie: checkPIE(elf),
    rpath: dynValues(elf, DT_RPATH).length > 0,
    runpath: dynValues(elf, DT_RUNPATH).length > 0,
    stripped: !elf.sections.some((s) => s.name === ".symtab"),
    fortify: checkFortify(elf),
    safeStack: hasSymbol(elf, "__safestack_init"),
    cfi: checkCFI(elf),
  };
}
