import { test } from "node:test";
import assert from "node:assert/strict";
import { parse } from "../../agent/src/common/numeric.ts";

test("UserDefaults numbers preserve exact integers and distinguish booleans and reals", () => {
  assert.deepEqual(parse("1000"), { kind: "integer", value: "1000" });
  assert.deepEqual(parse("9223372036854775807"), { kind: "integer", value: "9223372036854775807" });
  assert.deepEqual(parse("18446744073709551615"), { kind: "unsigned", value: "18446744073709551615" });
  assert.deepEqual(parse("-9223372036854775808"), { kind: "integer", value: "-9223372036854775808" });
  assert.deepEqual(parse("1.25e-2"), { kind: "real", value: 0.0125 });
  assert.deepEqual(parse("true", true), { kind: "boolean", value: true });
  assert.deepEqual(parse("0", true), { kind: "boolean", value: false });
  for (const text of ["", "NaN", "Infinity", "1e999", "0x10", "1oops", "18446744073709551616", "-9223372036854775809"])
    assert.throws(() => parse(text));
  assert.throws(() => parse("1000", true), /boolean/);
});
