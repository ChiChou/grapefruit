import type { Context } from "hono";
import { stream } from "hono/streaming";
import type { Transport } from "./transport.ts";

export function range(
  value: string,
  size: number,
): { start: number; end: number } | null {
  if (!value.startsWith("bytes=") || value.includes(",")) return null;
  const match = /^bytes=(\d*)-(\d*)$/.exec(value.trim());
  if (!match || (!match[1] && !match[2]) || size === 0)
    throw new Error("Range not satisfiable");
  const length = BigInt(size);
  let start: bigint, end: bigint;
  if (!match[1]) {
    const suffix = BigInt(match[2]);
    if (!suffix) throw new Error("Range not satisfiable");
    start = suffix >= length ? 0n : length - suffix;
    end = length - 1n;
  } else {
    start = BigInt(match[1]);
    end = match[2] ? BigInt(match[2]) : length - 1n;
    if (start >= length || start > end)
      throw new Error("Range not satisfiable");
    if (end >= length) end = length - 1n;
  }
  return { start: Number(start), end: Number(end) };
}

export async function download(
  c: Context,
  transport: Pick<Transport, "script" | "close" | "pipe">,
  path: string,
) {
  let size: number;
  try {
    size = Number(await transport.script.exports.len(path));
    if (!Number.isSafeInteger(size) || size < 0)
      throw new Error("Invalid file size");
  } catch {
    await transport.close();
    return c.text("file not found", 404);
  }
  c.header("Accept-Ranges", "bytes");
  c.header("Content-Type", "application/octet-stream");
  c.header("Cache-Control", "no-store");
  c.header(
    "Content-Disposition",
    `attachment; filename*=UTF-8''${encodeURIComponent(path.split("/").pop() || "download").replace(/['()*]/g, (ch) => `%${ch.charCodeAt(0).toString(16)}`)}`,
  );
  let part: ReturnType<typeof range> = null;
  if (
    c.req.method === "GET" &&
    c.req.header("Range") &&
    !c.req.header("If-Range")
  ) {
    try {
      part = range(c.req.header("Range")!, size);
    } catch {
      await transport.close();
      c.header("Content-Range", `bytes */${size}`);
      return c.body(null, 416);
    }
  }
  c.header("Content-Length", String(part ? part.end - part.start + 1 : size));
  if (part) {
    c.status(206);
    c.header("Content-Range", `bytes ${part.start}-${part.end}/${size}`);
  }
  if (c.req.method === "HEAD" || size === 0) {
    await transport.close();
    return c.body(null);
  }
  return stream(c, (output) =>
    transport.pipe(output, () =>
      transport.script.exports.pull(
        path,
        part?.start ?? 0,
        part?.end ?? size - 1,
      ),
    ),
  );
}
