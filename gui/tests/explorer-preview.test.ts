import { test } from "node:test";
import assert from "node:assert/strict";
import { typeFor } from "../src/lib/explorer.ts";

test("compiled models open as archives while ordinary plists retain their viewer", () => {
  for (const file of ["BookSnapshots 3.mom", "data.archive", "data.archiver"]) assert.equal(typeFor(file), "archive");
  for (const file of ["Info.plist", "Localizable.strings", "labels.loctable"]) assert.equal(typeFor(file), "plist");
  assert.equal(typeFor("BookSnapshots.momd"), "hex"); // Directories are handled before preview detection.
});
