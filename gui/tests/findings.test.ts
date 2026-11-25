import { it } from "node:test";
import assert from "node:assert/strict";
import { findings, matches, sameTarget } from "../src/lib/analysis/findings.ts";

it("keeps endpoint provenance and labels candidates without treating arbitrary words as secrets", () => {
  const rows = findings([
    { id: "0", name: "request https://api.test/v1?q=hello and http://dev.test/ping", address: 32 },
    { id: "1", name: "password token secret" },
    { id: "2", name: "https://alice:password@api.test/private" },
    { id: "3", name: "-----BEGIN PRIVATE KEY-----" },
  ]);
  assert.equal(rows.length, 4);
  assert.deepEqual(rows[0].source, { section: "strings", item: "0" });
  assert.equal(rows[0].address, 32);
  assert.match(rows[1].reason, /Cleartext/);
  assert.ok(!rows[2].name.includes("password"));
  assert.match(rows[3].reason, /fixture/);
});
it("matches endpoint origin and exact path, ignoring query and fragment only", () => {
  assert.ok(matches("https://API.test:443/v1?q=a", "https://api.test/v1?q=b#c"));
  for (const other of ["http://api.test/v1", "https://api.test/v10", "https://evil.test/v1", "https://api.test/V1", "https://api.test:444/v1", "invalid"]) assert.ok(!matches("https://api.test/v1", other));
});
it("requires the captured target's device, platform and identifier", () => {
  const target = { device: "phone", platform: "fruity", identifier: "app" };
  assert.ok(sameTarget(target, target));
  assert.ok(!sameTarget(target, { ...target, device: "other" }));
  assert.ok(!sameTarget(target, { ...target, identifier: "other" }));
  assert.ok(!sameTarget(target, { ...target, platform: "droid" }));
  assert.ok(!sameTarget({ ...target, identifier: undefined }, target));
});

it("indexes incoming and outgoing Hermes references without duplicate targets", async () => {
  const { index } = await import("../src/lib/analysis/references.ts");
  const f = [{ id: "0", name: "main" }, { id: "1", name: "send" }];
  const s = [{ id: "2", name: "https://api.test/" }];
  const refs = index(f, s, { strings: { 2: [0, 0], 999: [1] }, functions: { 1: [0] } });
  assert.deepEqual(refs.references(s[0], "strings"), [f[0]]);
  assert.deepEqual(refs.uses(f[0]), [{ section: "functions", item: f[1] }, { section: "strings", item: s[0] }]);
});
