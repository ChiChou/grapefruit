import { execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";

const [format, shape, size] = process.argv.slice(2);
if (!format) {
  for (const count of [5000, 50000]) {
    for (const shape of ["broad", "balanced", "deep"]) {
      for (const format of ["indexed", "nested"]) {
        process.stdout.write(execFileSync(process.execPath, ["--expose-gc", import.meta.filename, format, shape, String(count)], { encoding: "utf8" }));
      }
    }
  }
} else {
  const count = Number(size);
  const names = Array.from({ length: count }, (_, i) => `FixtureRuntimeClass${i}`);
  const parents = names.map((_, i) => i === 0 ? -1 : shape === "broad" ? 0 : shape === "balanced" ? Math.floor((i - 1) / 8) : i - 1);
  let value;
  const start = performance.now();
  if (format === "indexed") value = { names, parents };
  else {
    value = Object.create(null);
    const nodes = names.map(() => Object.create(null));
    names.forEach((name, i) => { (parents[i] === -1 ? value : nodes[parents[i]])[name] = nodes[i]; });
  }
  let json;
  try { json = JSON.stringify(value); }
  catch (error) {
    console.log(JSON.stringify({ format, shape, count, error: error.message }));
    process.exit(0);
  }
  const encodeMs = performance.now() - start;
  value = undefined;
  global.gc();
  const before = process.memoryUsage().heapUsed;
  const copies = [];
  const parseStart = performance.now();
  for (let i = 0; i < 10; i++) copies.push(JSON.parse(json));
  const parseMs = (performance.now() - parseStart) / copies.length;
  global.gc();
  const heapBytes = Math.round((process.memoryUsage().heapUsed - before) / copies.length);
  console.log(JSON.stringify({ format, shape, count, bytes: Buffer.byteLength(json), heapBytes, encodeMs: +encodeMs.toFixed(2), parseMs: +parseMs.toFixed(2) }));
}
