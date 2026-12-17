import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { it } from "node:test";
import { Evidence } from "../lib/evidence.ts";
import { drizzle, migrate } from "../lib/store/sqlite.ts";

const exec = promisify(execFile);

it("reads and exports existing evidence without a daemon, device, or database writes", async () => {
  const project = await mkdtemp(path.join(tmpdir(), "igf-evidence-"));
  await mkdir(path.join(project, "data"));
  const file = path.join(project, "data/data.db");
  const db = new DatabaseSync(file);
  migrate(drizzle(db), { migrationsFolder: path.resolve("drizzle") });
  const insert = db.prepare("INSERT INTO crypto (device_id, identifier, timestamp, symbol, direction, extra, data) VALUES (?, ?, ?, ?, ?, ?, ?)");
  for (let i = 0; i < 4; i++) insert.run("phone", "app", new Date().toISOString(), "encrypt", ">", JSON.stringify({ key: i, long: "x".repeat(9000) }), Buffer.from([0, 1, 255]));
  insert.run("other", "app", new Date().toISOString(), "secret", ">", "{}", null);
  const body = path.join(project, "data/body.bin");
  await writeFile(body, "response");
  db.prepare("INSERT INTO http_requests (device_id, identifier, request_id, data, attachment) VALUES (?, ?, ?, ?, ?)").run(
    "phone", "app", "request", JSON.stringify({ id: "request", url: "https://example.test", startTime: 0, method: "GET", size: 8, mimeType: "text/plain", requestHeaders: {} }), body,
  );
  db.close();
  const original = await readFile(file);
  const evidence = new Evidence(project);
  try {
    const target = { device: "phone", identifier: "app" };
    const page = evidence.list(1, { identifier: "app" });
    assert.equal(page.nextOffset, 1);
    assert.equal(page.datasets[0].device, "other");
    const rest = evidence.list(2, { offset: 1 });
    assert.equal(rest.nextOffset, null);
    assert.deepEqual(rest.datasets.map(row => row.kind), ["crypto", "http"]);
    assert.throws(() => evidence.list(1, { offset: -1 }), /offset/);
    assert.throws(() => evidence.list(1, { kind: "constructor" }), /Unknown/);
    assert.equal(evidence.list(1, { device: "phone' OR 1=1" }).datasets.length, 0);
    const inventory = path.join(project, "inventory.json");
    const args = ["--input-type=module", "-e", 'import { run } from "./src/evidence.ts"; await run(process.argv.slice(1));',
      "evidence", "list", "crypto", "--device", "phone", "--project", project, "--output", inventory];
    await exec(process.execPath, args);
    assert.deepEqual(JSON.parse(await readFile(inventory, "utf8")).datasets,
      [{ ...target, kind: "crypto", records: 4, firstId: 1, latestId: 4 }]);
    await assert.rejects(exec(process.execPath, args), /EEXIST/);
    const first = evidence.query("crypto", { ...target, limit: 2 });
    assert.equal(first.records.length, 2);
    assert.equal(first.nextBefore, 3);
    assert.equal((first.records[0] as { dataBytes: number }).dataBytes, 3);
    const second = evidence.query("crypto", { ...target, before: Number(first.nextBefore), limit: 2 });
    assert.deepEqual(second.records.map((row: any) => row.id), [2, 1]);
    assert.equal(second.nextBefore, null);
    assert.deepEqual(evidence.query("crypto", { ...target, after: 3 }).records.map((row: any) => row.id), [4]);
    assert.throws(() => evidence.query("crypto; DROP TABLE crypto", target), /Unknown evidence kind/);
    assert.throws(() => evidence.query("crypto", { ...target, limit: -1 }), /--limit/);
    assert.throws(() => evidence.query("crypto", { ...target, before: NaN }), /--before/);
    assert.equal(evidence.query("crypto", { ...target, identifier: "app' OR 1=1 --" }).records.length, 0);
    const output = path.join(project, "full.json");
    await evidence.export("crypto", { ...target, limit: 1 }, output);
    const full = JSON.parse(await readFile(output, "utf8"));
    assert.equal(full.records[0].extra.long.length, 9000);
    assert.equal(full.nextBefore, 4);
    await assert.rejects(evidence.export("crypto", target, output), /EEXIST/);
    const bytes = path.join(project, "crypto.bin");
    await evidence.attachment("crypto", target, 1, bytes);
    assert.deepEqual(await readFile(bytes), Buffer.from([0, 1, 255]));
    await assert.rejects(evidence.attachment("crypto", { ...target, device: "other" }, 1, path.join(project, "wrong.bin")), /not found/);
    const har = path.join(project, "capture.har");
    await evidence.export("http", target, har, "har");
    assert.equal(JSON.parse(await readFile(har, "utf8")).log.entries[0].response.content.text, "response");
    const { stdout } = await exec(process.execPath, ["--input-type=module", "-e", 'import { run } from "./src/evidence.ts"; await run(process.argv.slice(1));', "evidence", "query", "crypto", "--project", project, "--device", "phone", "--bundle", "app", "--limit", "1"]);
    assert.equal(JSON.parse(stdout).records.length, 1);
    assert.deepEqual(await readFile(file), original);
  } finally {
    evidence.close();
    await rm(project, { recursive: true, force: true });
  }
});

it("reports an empty project without creating its database and rejects external attachments", async () => {
  const project = await mkdtemp(path.join(tmpdir(), "igf-evidence-empty-"));
  try {
    const empty = new Evidence(project);
    assert.deepEqual(empty.list(), { datasets: [], truncated: false, nextOffset: null });
    assert.equal(empty.query("http", { device: "phone", identifier: "app" }).records.length, 0);
    empty.close();
    assert.equal(existsSync(path.join(project, "data")), false);
    await mkdir(path.join(project, "data"));
    const outside = path.join(project, "outside");
    await writeFile(outside, "private");
    const db = new DatabaseSync(path.join(project, "data/data.db"));
    migrate(drizzle(db), { migrationsFolder: path.resolve("drizzle") });
    db.prepare("INSERT INTO http_requests (device_id, identifier, request_id, data, attachment) VALUES (?, ?, ?, ?, ?)").run("phone", "app", "request", "{}", outside);
    db.close();
    const evidence = new Evidence(project);
    try {
      await assert.rejects(evidence.attachment("http", { device: "phone", identifier: "app" }, 1, path.join(project, "copy")), /outside/);
    } finally { evidence.close(); }
  } finally { await rm(project, { recursive: true, force: true }); }
});
