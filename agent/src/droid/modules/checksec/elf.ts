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
import { evaluate, type Facts, type Result } from "../../../common/checksec/index.js";
import { properties as decode } from "../../../common/checksec/properties.js";
export type ELFResult = Result;
const PT_NOTE = 4;
const NT_GNU_PROPERTY_TYPE_0 = 5;
function properties(elf: ELFParsed): NonNullable<Facts["properties"]> {
  const result: NonNullable<Facts["properties"]> = {};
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
        const data = base.add(start).readByteArray(descsz);
        if (!data) throw new Error("Unable to read GNU properties");
        Object.assign(result, decode(new Uint8Array(data), String(elf.eMachine), elf.is64));
      }
      off = end;
    }
  }

  return result;
}

export default function checksec(mod: Module): Result {
  const elf = parseELF(mod);
  const errors = elf.errors;
  let props: Facts["properties"];
  try { props = properties(elf); } catch (error) { errors.push(`GNU properties: ${String(error)}`); }
  const tags: Record<number, string> = { 15: "RPATH", 24: "BIND_NOW", 29: "RUNPATH", 30: "FLAGS", 0x6ffffffb: "FLAGS_1" };
  const segments: Record<number, string> = { 1: "LOAD", 3: "INTERP", 0x6474e551: "GNU_STACK", 0x6474e552: "GNU_RELRO" };
  return evaluate({
    format: "ELF", source: "memory", arch: elf.eMachine === 183 ? "ARM64" : String(elf.eMachine),
    fileType: ({ 1: "REL", 2: "EXEC", 3: "DYN" } as Record<number, string>)[elf.eType] ?? String(elf.eType),
    imports: elf.imports, exports: elf.exports, symbols: elf.symbols,
    sections: elf.sections?.map((s) => s.name),
    segments: elf.phdrs.map((p) => ({ name: segments[p.type] ?? String(p.type), permissions: `${p.flags & 4 ? "r" : "-"}${p.flags & 2 ? "w" : "-"}${p.flags & 1 ? "x" : "-"}` })),
    dynamic: elf.dyn.map((d) => ({ tag: tags[d.tag] ?? String(d.tag), value: d.val })),
    properties: props, errors,
  });
}
