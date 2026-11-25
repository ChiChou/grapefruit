import { test } from "node:test";
import assert from "node:assert/strict";
import { parse } from "../src/lib/prototype.ts";

test("C prototypes retain raw types and distinguish UTF-8 strings from ordinary pointers", () => {
  const result = parse("const char *lookup(pid_t pid, const char *name, void *context, char **out);");
  assert.equal(result.error, undefined);
  assert.equal(result.value?.returns.type, "char *");
  assert.deepEqual(result.value?.args.map((arg) => arg.type), ["int", "char *", "pointer", "pointer"]);
  assert.deepEqual(result.value?.args.map((arg) => arg.name), ["pid", "name", "context", "out"]);
  assert.equal(result.value?.args[1].c, "const char *");
});

test("C prototypes support void, unnamed parameters, callbacks, opaque pointers, arrays and variadics", () => {
  assert.deepEqual(parse("void reset(void)").value?.args, []);
  assert.deepEqual(parse("int fn(unsigned long, void (*callback)(int, const char *), struct context *ctx, char name[16], ...);").value?.args.map((arg) => arg.type), ["ulong", "pointer", "pointer", "char *"]);
  assert.equal(parse("void f(char *argv[4]);").value?.args[0].type, "pointer");
  assert.equal(parse("int log(const char *fmt, ...);").value?.variadic, true);
  assert.equal(parse("/* header */ int f(\n int x // argument\n);").value?.args[0].name, "x");
});

test("unknown types, syntax errors and unsupported ABI values cannot become hooks", () => {
  for (const source of ["", "int", "int int(void)", "int f(int int)", "int f(void (*int)(int))", "int f(int,)", "int f(,int)", "int f(int x", "int f(void x)", "int f(int a, int a)", "int f(...)", "int f(..., int x)", "mystery_t f(void)", "int f(unknown_t *x)", "int f(struct item x)", "int f(long double x)", "int f(int x); int g(void);", "int f(int = 3)", "int f(void (*cb)(unknown_t))"]) {
    const result = parse(source);
    assert.equal(result.value, undefined, source);
    assert.ok(result.error?.message, source);
    assert.ok(Number.isFinite(result.error?.start), source);
  }
  assert.match(parse("void wrong(void)", {}, "right").error!.message, /Expected function name right/);
});

test("SDK aliases are explicit and retain source for future reinterpretation", () => {
  const source = "OSStatus query(const audit_token_t *token);";
  const result = parse(source, { OSStatus: "int32", "audit_token_t *": "pointer" });
  assert.equal(result.value?.returns.type, "int32");
  assert.equal(result.value?.args[0].type, "pointer");
  assert.equal(result.value?.source, source);
  assert.ok(parse("void f(audit_token_t value)", { "audit_token_t *": "pointer" }).error);
});
