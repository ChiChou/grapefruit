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

import type { Check, Facts, Result } from "./types.js";
export type { Check, Facts, Result, Report } from "./types.js";

// Mach-O adds one ABI underscore; ELF symbol versions are suffixes, not names.
function name(value: string, format: Facts["format"]) {
  return format === "Mach-O" ? value.replace(/^_/, "") : value.split("@")[0];
}
const fortify = ["memcpy", "memmove", "mempcpy", "memset", "stpcpy", "stpncpy", "strcat", "strcpy", "strncat", "strncpy", "snprintf", "sprintf", "vsnprintf", "vsprintf", "fprintf", "printf", "vfprintf", "vprintf", "read", "pread", "recv", "recvfrom", "fgets", "getcwd", "readlink", "poll"];

export function evaluate(f: Facts): Result {
  const checks: Check[] = [];
  const add = (id: string, title: string, category: string, detected: boolean | undefined, description: string, polarity: Check["polarity"] = "positive", value?: string, status?: Check["status"]) => {
    checks.push({ id, name: title, category, detected, polarity,
      value: value ?? (detected === undefined ? "Unknown" : detected ? "Present" : "Not detected"),
      status: status ?? (detected === undefined ? "unknown" : polarity === "info" ? "informational" : detected === (polarity === "positive") ? "pass" : "fail"),
      evidence: [{ strategy: f.source, description, confidence: category === "symbols" ? "heuristic" : "metadata" }] });
  };
  const imported = f.imports?.map((s) => name(s.name, f.format));
  const symbols = [...(imported ?? []), ...(f.symbols ?? []).map((s) => name(s.name, f.format)), ...(f.exports ?? []).map((s) => name(s.name, f.format))];
  const match = (pattern: RegExp) => symbols.some((s) => pattern.test(s)) ? true : f.imports && f.symbols ? false : undefined;
  const symbol = (id: string, title: string, pattern: RegExp) => {
    const found = symbols.filter((s) => pattern.test(s));
    const detected = match(pattern);
    add(id, title, "symbols", detected, found.length ? `Symbol evidence: ${[...new Set(found)].join(", ")}. This does not establish coverage of every function.` : "No matching symbol was observed; stripped or inlined instrumentation may be invisible.", "positive", undefined, detected ? "pass" : "unknown");
  };
  symbol("canary", "Canary", /^__stack_chk_(fail(?:_local)?|guard)$/);
  symbol("cfi", "CFI", /^__(?:cfi_(?:check|init|slowpath(?:_diag)?)|ubsan_handle_cfi_.*)$/);
  add("stripped", "Stripped", "symbols", f.stripped, "Symbol-table metadata; stripping is informational. Live symbol enumeration cannot establish that the original file was stripped.", "info");
  const checked = new Set(imported?.filter((s) => /^__.+_chk$/.test(s)));
  const candidates = new Set(fortify.filter((s) => imported?.includes(s) || checked.has(`__${s}_chk`)));
  add("fortify", "Fortify", "symbols", imported ? checked.size > 0 : undefined,
    `${checked.size} checked imports; ${candidates.size} recognized function families. This is a symbol heuristic, not call-site coverage or a complete libc inventory.`, "info", imported ? `${checked.size} checked / ${candidates.size} known families` : "Unknown");
  const rwx = f.segments?.filter((s) => s.permissions.includes("w") && s.permissions.includes("x"));
  add("rwx", "Writable executable segments", "sections", rwx ? rwx.length > 0 : undefined, rwx?.length ? rwx.map((s) => s.name).join(", ") : "Declared segment permissions; not a measurement of current memory mappings.", "negative");

  if (f.format === "ELF") {
    const has = (tag: string) => f.dynamic?.some((d) => d.tag === tag);
    const flag = (tag: string, bit: number) => f.dynamic?.some((d) => d.tag === tag && (d.value & bit) !== 0);
    const interp = f.segments?.some((s) => s.name === "INTERP");
    const dyn = f.fileType === "DYN";
    const pie = dyn && (interp || flag("FLAGS_1", 0x08000000));
    add("pie", "PIE", "header", pie, `ELF type ${f.fileType}; PT_INTERP and DF_1_PIE distinguish executables from shared objects.`, "positive", pie ? interp ? "PIE" : "Static PIE" : dyn ? "Shared object" : f.fileType === "REL" ? "Relocatable" : "Disabled", dyn && !pie || f.fileType === "REL" ? "not_applicable" : undefined);
    const stack = f.segments?.find((s) => s.name === "GNU_STACK");
    add("nx", "NX stack", "header", stack ? !stack.permissions.includes("x") : undefined, stack ? `PT_GNU_STACK permissions: ${stack.permissions}. Declared stack policy only.` : "No GNU_STACK declaration available; effective stack policy is not established.");
    const relro = f.segments?.some((s) => s.name === "GNU_RELRO");
    const now = has("BIND_NOW") || flag("FLAGS", 8) || flag("FLAGS_1", 1);
    add("relro", "RELRO", "load_commands", relro === undefined || relro && !f.dynamic ? undefined : !!(relro && now), "Full RELRO requires a GNU_RELRO segment and immediate binding (BIND_NOW, DF_BIND_NOW or DF_1_NOW).", "positive", relro === undefined || relro && !f.dynamic ? "Unknown" : relro ? now ? "Full" : "Partial" : "None");
    for (const tag of ["RPATH", "RUNPATH"]) add(tag.toLowerCase(), tag, "load_commands", has(tag), f.dynamic?.filter((d) => d.tag === tag).map((d) => d.path ?? "Path not available from collector").join("; ") || "No declaration observed.", "info");
    symbol("safestack", "SafeStack", /^__safestack_init$/);
    for (const key of ["ibt", "shstk", "pac", "bti"] as const) add(key, key.toUpperCase(), "header", f.properties?.[key], "GNU property declaration; does not establish OS or hardware enforcement.", "info");
  } else {
    const execute = f.fileType === "EXECUTE";
    add("pie", "PIE", "header", f.flags === undefined ? undefined : !!(f.flags & 0x200000), "MH_PIE applies to executable images; libraries are position-independent by design.", "positive", execute ? undefined : "Library / object", execute ? undefined : "not_applicable");
    add("nx", "NX stack", "header", f.flags === undefined ? undefined : !(f.flags & 0x20000), "Mach-O MH_ALLOW_STACK_EXECUTION declaration; not current memory permissions.");
    add("heap-nx", "NX heap", "header", /arm64/i.test(f.arch) ? true : f.flags === undefined ? undefined : !!(f.flags & 0x1000000), "ARM64 has a non-executable heap by default; other architectures use MH_NO_HEAP_EXECUTION.");
    symbol("arc", "ARC", /^(?:objc_(?:retain.*|release|storeStrong|.*Weak.*|autorelease.*)|swift_(?:retain|release|allocObject|bridgeObjectRetain|bridgeObjectRelease))$/);
    symbol("stack-probe", "Stack probing", /^__(?:chkstk_darwin|chkstk)$/);
    symbol("typed-allocation", "Typed allocation", /^(?:malloc_type_(?:malloc|calloc|realloc|valloc|aligned_alloc)|_Z(?:nwm|nam|dlPv|daPv)St19__type_descriptor_t)$/);
    const auth = f.sections?.filter((s) => ["__auth_stubs", "__auth_got", "__auth_ptr"].includes(s));
    const sub = f.subtype === undefined ? undefined : f.subtype & 0xffffff;
    add("pac", "PAC", "header", /arm64/i.test(f.arch) ? sub === 2 || sub === 12 || !!auth?.length ? true : f.subtype !== undefined && f.sections ? false : undefined : false, `CPU subtype ${sub ?? "unknown"}; authenticated sections: ${auth?.join(", ") || "none observed"}. Target metadata does not prove instruction coverage.`, "info", sub === 12 ? "arm64e.x1 target" : undefined);
    add("codesign", "Code signature", "codesign", f.commands?.some((c) => c.type === "CODE_SIGNATURE"), "LC_CODE_SIGNATURE presence only; signature validity and trust are not verified.", "info");
    const enc = f.commands?.filter((c) => c.type === "ENCRYPTION_INFO" || c.type === "ENCRYPTION_INFO_64");
    add("encryption", "Encryption declaration", "load_commands", enc ? enc.some((c) => c.cryptId !== undefined && c.cryptId !== 0) : undefined, "cryptid declaration in the original header; loaded pages may already be decrypted.", "info");
    add("rpath", "RPATH", "load_commands", f.commands?.some((c) => c.type === "RPATH"), f.commands?.filter((c) => c.type === "RPATH").map((c) => c.path ?? "Path unavailable").join("; ") || "No RPATH observed.", "info");
    add("data-const", "Read-only data segment", "sections", f.segments?.some((s) => s.name === "__DATA_CONST"), "__DATA_CONST declaration; the loader may change protections after fixups.", "info");
  }
  return { arch: f.arch, file_type: f.fileType, source: f.source, checks, errors: f.errors ?? [] };
}
