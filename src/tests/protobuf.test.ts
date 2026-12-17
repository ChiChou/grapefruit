import assert from "node:assert/strict";
import { test } from "node:test";
import { decode } from "../lib/protobuf.ts";

const parse = (hex: string, grpc = false) => decode(Buffer.from(hex, "hex"), grpc).messages;

test("preserves repeated tags, offsets, full unsigned precision and binary previews", () => {
  const [msg] = parse("08ffffffffffffffffff0108011101000000000000001d02000000220268692201ff");
  assert.deepEqual(msg.fields.map(f => f.number), [1, 1, 2, 3, 4, 4]);
  assert.deepEqual(msg.fields.map(f => f.offset), [0, 11, 13, 22, 27, 31]);
  assert.deepEqual(msg.fields.slice(0, 4).map(f => f.unsigned), ["18446744073709551615", "1", "1", "2"]);
  assert.equal(msg.fields[4].utf8, "hi");
  assert.equal(msg.fields[5].utf8, undefined);
  const [large] = parse("0a8101" + "61".repeat(129));
  assert.equal(large.fields[0].hex?.length, 256);
  assert.equal(large.fields[0].truncated, true);
});

test("respects gRPC frame boundaries including empty messages", () => {
  const frames = parse("000000000000000000020803", true);
  assert.deepEqual(frames.map(m => m.length), [0, 2]);
  assert.equal(frames[1].fields[0].offset, 10);
  for (const bad of ["00", "0100000000", "0000000001", "0000000001080000000000"])
    assert.throws(() => parse(bad, true), /byte/);
});

test("rejects invalid tags, overflow, truncation and excessive fields", () => {
  for (const bad of ["00", "0e", "8080808010", "0880", "08ffffffffffffffffff02", "0a0261", "0d01", "09"])
    assert.throws(() => parse(bad), /byte/);
  assert.throws(() => parse("0801".repeat(10001)), /10000 fields/);
});
