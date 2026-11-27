import { Hono } from "hono";
import { stream } from "hono/streaming";
import { download } from "../lib/download.ts";
import { create as createTransport } from "../lib/transport.ts";
import * as middleware from "../lib/middleware.ts";

const routes = new Hono()
  .get("/memory/:device/:pid", middleware.device, async (c) => {
    const address = c.req.query("address") ?? "";
    const size = Number(c.req.query("size"));
    const pid = Number(c.req.param("pid"));
    if (!/^0x[0-9a-f]+$/i.test(address)) return c.text("invalid address", 400);
    if (!Number.isSafeInteger(size) || size < 1) return c.text("invalid size", 400);
    if (!Number.isSafeInteger(pid) || pid <= 0) return c.text("invalid pid", 400);
    const transport = await createTransport(c.get("device"), pid);
    const { script } = transport;
    c.header("Content-Type", "application/octet-stream");
    c.header("Content-Length", String(size));
    c.header("Content-Disposition", `attachment; filename="memory-${pid}-${address.slice(2)}-${size}.bin"`);
    return stream(c, (streamer) => new Promise<void>((resolve, reject) => {
      let settled = false;
      const fail = (error: unknown) => { if (!settled) { settled = true; reject(error); } };
      script.message.connect((message, data) => {
        if (message.type !== "send") return;
        const event = message.payload as { event: string; message?: string };
        if (event.event === "info") script.post({ type: "ack" });
        else if (event.event === "data" && data) void streamer.write(new Uint8Array(data)).then(() => script.post({ type: "ack" }), fail);
        else if (event.event === "end" && !settled) { settled = true; resolve(); }
        else if (event.event === "error") fail(new Error(event.message ?? "memory capture failed"));
      });
      streamer.onAbort(() => fail(new Error("Memory download cancelled")));
      script.exports.dumpMemory(address, size).catch(fail);
    }).finally(() => transport.close()));
  })
  .on(["HEAD", "GET"], "/download/:device/:pid", middleware.device, async (c) => {
    const path = c.req.query("path");
    const pid = Number(c.req.param("pid"));
    if (!path) return c.text("invalid path", 400);
    if (!Number.isSafeInteger(pid) || pid <= 0) return c.text("invalid pid", 400);
    return download(c, await createTransport(c.get("device"), pid), path);
  })
  .on(["HEAD", "GET"], "/dump/:device/:pid", middleware.device, async (c) => {
    const path = c.req.query("path");
    if (typeof path !== "string") return c.text("invalid path", 400);

    const device = c.get("device");
    const pid = parseInt(c.req.param("pid"), 10);
    const transport = await createTransport(device, pid);
    const { script } = transport;

    let size: number;
    try {
      size = await script.exports.len(path);
    } catch (e) {
      console.error(e);
      await transport.close();
      return c.text("file not found", 404);
    }

    c.header("Content-Length", size.toString());
    c.header(
      "Content-Disposition",
      `attachment; filename="${path.split("/").pop()}"`,
    );

    if (c.req.method === "HEAD") {
      await transport.close();
      return c.body(null);
    }

    return stream(c, (streamer) => {
      return new Promise<void>((resolve, reject) => {
        script.message.connect((message, data) => {
          if (message.type !== "send") return;
          const event = message.payload as { event: string; message?: string; size?: number };

          switch (event.event) {
            case "info":
              script.post({ type: "ack" });
              break;
            case "data":
              if (data) streamer.write(new Uint8Array(data));
              script.post({ type: "ack" });
              break;
            case "end":
              resolve();
              break;
            case "error":
              reject(new Error(event.message ?? "dump failed"));
              break;
          }
        });

        // no need to await this, the real resolve happens
        // in the message handler once the process is complete
        script.exports.dump(path).catch(reject);
      }).finally(() => transport.close());
    });
  })
  .get("/resource/:device/:pid", middleware.device, async (c) => {
    const type = c.req.query("type");
    const name = c.req.query("name");
    if (typeof type !== "string" || typeof name !== "string")
      return c.text("invalid params", 400);

    const device = c.get("device");
    const pid = parseInt(c.req.param("pid"), 10);
    const transport = await createTransport(device, pid);
    const { script, controller } = transport;

    let size: number;
    try {
      size = await script.exports.resourceLen(type, name);
    } catch (e) {
      console.error(e);
      await transport.close();
      return c.text("resource not found", 404);
    }

    c.header("Content-Length", size.toString());
    c.header(
      "Content-Disposition",
      `attachment; filename="${name}"`,
    );

    return stream(c, (streamer) =>
      transport.pipe(streamer, () => script.exports.pullResource(type, name)),
    );
  })
  .post("/upload/:device/:pid", middleware.device, async (c) => {
    const formBody = await c.req.parseBody();
    const path = formBody["path"];
    if (typeof path !== "string") return c.text("invalid path", 400);

    const device = c.get("device");
    const pid = parseInt(c.req.param("pid"), 10);
    const transport = await createTransport(device, pid);
    const { script, controller } = transport;

    const file = formBody["file"];
    if (!(file instanceof File)) return c.text("invalid request", 400);

    // Set up agent recv() handler before sending any stream messages
    await script.exports.push(path);

    await new Promise<void>((resolve, reject) => {
      const writable = controller.open(`${pid}:${path}`, {
        meta: { type: "data" },
      });

      writable.on("error", reject);
      writable.on("finish", () => resolve());

      const reader = file.stream().getReader();
      const pump = () => {
        reader.read().then(({ done, value }) => {
          if (done) {
            writable.end();
            return;
          }
          if (!writable.write(value)) {
            writable.once("drain", pump);
          } else {
            pump();
          }
        }, reject);
      };
      pump();
    });

    await transport.close();

    return c.text("upload complete");
  });

export default routes;
