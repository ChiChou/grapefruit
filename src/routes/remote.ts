import { X509Certificate } from "node:crypto";
import type { DeviceManager } from "frida";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { z } from "zod";

import env from "../lib/env.ts";

const certificatePattern = /^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE-----$/;

const options = z.strictObject({
  origin: z.string().regex(/^[!-~]{1,2048}$/).optional(),
  token: z.string().min(1).max(8192).refine((value) => !value.includes("\0")).optional(),
  certificate: z.string().trim().regex(certificatePattern).optional(),
});

type Manager = Pick<DeviceManager, "addRemoteDevice" | "removeRemoteDevice" | "getDeviceById">;

export function remote(manager: Manager) {
  return new Hono()
    .put("/:hostname", bodyLimit({ maxSize: 64 * 1024 }), async (c) => {
      const body = await c.req.text();
      const contentType = c.req.header("content-type")?.split(";")[0].trim().toLowerCase();
      if (body && contentType !== "application/json") {
        return c.text("Expected JSON", 415);
      }
      const parsed = options.safeParse(body ? await c.req.json().catch(() => null) : {});
      if (!parsed.success) return c.text("Invalid remote device options", 400);
      const config = parsed.data;
      if (config.certificate) {
        try {
          // Frida treats single-line strings as paths on the IGF host.
          config.certificate = new X509Certificate(config.certificate).toString();
        } catch {
          return c.text("Invalid public certificate", 400);
        }
      }
      try {
        await manager.addRemoteDevice(c.req.param("hostname"), config);
      } catch {
        return c.text("Failed to add remote device", 502);
      }
      return c.body(null, 204);
    })
    .delete("/:hostname", async (c) => {
      const hostname = c.req.param("hostname");
      const deviceExists = await manager
        .getDeviceById(hostname, env.timeout)
        .then((dev) => dev.type === "remote")
        .catch(() => false);

      if (!deviceExists) {
        return c.json({ error: "remote device not found" }, 404);
      }
      await manager.removeRemoteDevice(hostname.replace(/^socket@/, ""));
      return c.body(null, 204);
    });
}
