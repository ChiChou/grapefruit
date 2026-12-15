import { createServer, type IncomingMessage } from "node:http";
import { isIP } from "node:net";
import { getRequestListener } from "@hono/node-server";

export interface Web {
  host: string;
  origin?: string;
  devPort?: number;
}

export function origin(value: string) {
  const url = URL.parse(value);
  if (!url || !["http:", "https:"].includes(url.protocol) || value !== url.origin) {
    throw new Error("--origin must be an exact HTTP(S) origin, e.g. https://igf.example.com");
  }
  return url.origin;
}

export function loopback(address: string) {
  return address === "::1" || (isIP(address) === 4 && address.startsWith("127."));
}

export function address(host: string, port: number) {
  const name = isIP(host) === 6 ? `[${host}]` : host;
  return new URL(`http://${name}:${port}`).origin;
}

function expected(req: IncomingMessage, config: Web) {
  const host = req.headers.host?.toLowerCase();
  if (!host) return;
  if (config.origin) {
    if (new URL(config.origin).host === host) return config.origin;
    return;
  }

  const { localPort, localAddress } = req.socket;
  if (!localPort || !localAddress) return;
  const ip = localAddress.replace(/^::ffff:/, "");
  const names = [ip, config.host];
  if (loopback(ip)) names.push("localhost");
  for (const name of names) {
    const url = address(name, localPort);
    if (url === `http://${host}`) return url;
  }
  if (config.devPort && loopback(ip)) {
    for (const name of ["localhost", "127.0.0.1", "::1"]) {
      const url = address(name, config.devPort);
      if (url === `http://${host}`) return url;
    }
  }
}

export function allowed(req: IncomingMessage, config: Web) {
  const target = expected(req, config);
  if (!target) return false;
  const site = req.headers["sec-fetch-site"];
  if (site !== undefined && site !== "same-origin" && site !== "none") return false;
  const { origin, referer, upgrade } = req.headers;
  if (origin !== undefined) return origin === target;
  if (upgrade || (req.method !== "GET" && req.method !== "HEAD")) return false;
  return referer === undefined || URL.parse(referer)?.origin === target;
}

export function http(fetch: Parameters<typeof getRequestListener>[0], config: Web) {
  const handle = getRequestListener(fetch);
  return createServer((req, res) => {
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'");
    res.setHeader("X-Content-Type-Options", "nosniff");
    if (!allowed(req, config)) {
      res.writeHead(403).end("Forbidden");
      return;
    }
    void handle(req, res);
  });
}

export function listen(server: ReturnType<typeof createServer>, config: Web & {
  socket?: string;
  port: number;
}) {
  if (config.socket === undefined) {
    return server.listen(config.port, config.host);
  }
  if (process.platform === "win32" || !config.socket.startsWith("/")) {
    throw new Error("--socket requires an absolute Unix filesystem path");
  }
  if (!config.origin) throw new Error("--socket requires --origin");
  // Create the socket with owner/group access only. Never unlink an existing path.
  const mask = process.umask(0o117);
  try {
    return server.listen(config.socket);
  } finally {
    process.umask(mask);
  }
}
