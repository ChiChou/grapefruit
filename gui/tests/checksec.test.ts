import { test } from "node:test";
import assert from "node:assert/strict";
import { format } from "../src/lib/checksec/types.ts";
import { evaluate } from "../../agent/src/common/checksec/index.ts";
import { properties } from "../../agent/src/common/checksec/properties.ts";
import type { Facts } from "../../agent/src/common/checksec/types.ts";
import { facts } from "../src/lib/checksec/lief.ts";
test("signature detection avoids Java class magic and handles fat Mach-O", () => {
  const java = new Uint8Array(12); const view = new DataView(java.buffer);
  view.setUint32(0, 0xcafebabe); view.setUint32(4, 65); view.setUint32(8, 12);
  assert.equal(format(java.buffer), undefined);
  view.setUint32(4, 2); assert.equal(format(java.buffer), "Mach-O");
  assert.equal(format(new ArrayBuffer(3)), undefined);
  assert.equal(format(Uint8Array.of(0x7f, 69, 76, 70).buffer), "ELF");
});

const elf: Facts = { format: "ELF", source: "file", arch: "ARM64", fileType: "DYN", imports: [], symbols: [], exports: [], segments: [], dynamic: [], sections: [] };
const check = (f: Facts, id: string) => evaluate(f).checks.find((c) => c.id === id)!;
test("ELF distinguishes DSO, dynamic PIE and static PIE", () => {
  assert.equal(check(elf, "pie").value, "Shared object");
  assert.equal(check({ ...elf, segments: [{ name: "INTERP", permissions: "r--" }] }, "pie").value, "PIE");
  assert.equal(check({ ...elf, dynamic: [{ tag: "FLAGS_1", value: 0x08000000 }] }, "pie").value, "Static PIE");
});
test("RELRO requires both a segment and immediate binding through any supported tag", () => {
  for (const dynamic of [[{ tag: "BIND_NOW", value: 0 }], [{ tag: "FLAGS", value: 8 }], [{ tag: "FLAGS_1", value: 1 }]]) {
    assert.equal(check({ ...elf, dynamic }, "relro").value, "None");
    assert.equal(check({ ...elf, dynamic, segments: [{ name: "GNU_RELRO", permissions: "r--" }] }, "relro").value, "Full");
  }
  assert.equal(check({ ...elf, segments: [{ name: "GNU_RELRO", permissions: "r--" }] }, "relro").value, "Partial");
});
test("missing stack declaration and symbol evidence remain unknown", () => {
  assert.equal(check(elf, "nx").status, "unknown");
  assert.equal(check(elf, "canary").status, "unknown");
  assert.equal(check({ ...elf, segments: [{ name: "GNU_STACK", permissions: "rw-" }] }, "nx").status, "pass");
  assert.equal(check({ ...elf, segments: [{ name: "GNU_STACK", permissions: "rwx" }] }, "nx").status, "fail");
});
test("file and memory facts produce equivalent rules with distinct provenance", () => {
  const f = { ...elf, imports: [{ name: "__stack_chk_fail@GLIBC_2.4" }, { name: "__memcpy_chk" }] };
  const a = evaluate(f), b = evaluate({ ...f, source: "memory" });
  assert.deepEqual(a.checks.map(({ evidence, ...c }) => c), b.checks.map(({ evidence, ...c }) => c));
  assert.equal(check(f, "canary").status, "pass");
  assert.equal(check(f, "fortify").value, "1 checked / 1 known families");
});
test("Mach-O ABI normalization preserves meaningful leading underscores", () => {
  const f: Facts = { ...elf, format: "Mach-O", fileType: "EXECUTE", flags: 0x200000, imports: ["_swift_release", "__ZnwmSt19__type_descriptor_t", "___chkstk_darwin", "___stack_chk_fail"].map((name) => ({ name })), symbols: [{ name: "___ubsan_handle_cfi_check_fail" }] };
  for (const id of ["arc", "typed-allocation", "stack-probe", "canary", "cfi", "pie"]) assert.equal(check(f, id).status, "pass", id);
  assert.equal(check({ ...f, fileType: "DYLIB" }, "pie").status, "not_applicable");
  assert.equal(check({ ...f, flags: 0x20000 }, "nx").status, "fail");
  assert.equal(check(f, "heap-nx").status, "pass");
});
test("GNU property decoder handles architecture, bit flags and truncated buffers", () => {
  const data = new Uint8Array(16), view = new DataView(data.buffer);
  view.setUint32(0, 0xc0000000, true); view.setUint32(4, 4, true); view.setUint32(8, 3, true);
  assert.deepEqual(properties(data, "ARM64", true), { bti: true, pac: true });
  assert.deepEqual(properties(data, "X86_64", true), {});
  assert.throws(() => properties(data.subarray(0, 11), "ARM64", true), /Truncated/);
});
test("LIEF adapter preserves unknown stripping when symbol metadata is missing", () => {
  const f = facts({ info: { format: "Mach-O", arch: "ARM64", file_type: "DYLIB", entry: "0x0", base: "0x0", nx: true, pie: true }, sections: [], segments: [], symbols: [{ name: "foo", address: "0x0" }], imports: [], exports: [], functions: [], libraries: [], relocations: [] });
  assert.equal(check(f, "stripped").status, "unknown");
});
