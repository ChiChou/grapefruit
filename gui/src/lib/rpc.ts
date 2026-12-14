import type { Socket } from "socket.io-client";
import type { Common, RemoteRPC } from "@agent/common/registry";
import type { RPCRoute as Fruity } from "@agent/fruity/registry";
import type { RPCRoute as Droid } from "@agent/droid/registry";
import type { ServerToClientEvents, ClientToServerEvents } from "../../../src/rpc/events.ts";
import {
  backend, listener, remote, ui, version,
  type Remote, type Handlers,
} from "../../../src/rpc/contract.ts";

export * from "../../../src/rpc/events.ts";
export { version };

export type Session = Socket<ServerToClientEvents, ClientToServerEvents>;
export type AsyncFruityRPC = RemoteRPC<Fruity>;
export type AsyncDroidRPC = RemoteRPC<Droid>;
export type CommonRPC = RemoteRPC<Common>;
export type Backend = Remote<typeof backend>;
export type UI = Handlers<typeof ui>;

type Platform = "fruity" | "droid";

type Operation<T> = (modern: boolean, timeout: number) => Promise<T>;

function queue(socket: Session, timeout: number) {
  let state: "waiting" | "ready" | "stopped" = "waiting";
  let modern = false;
  const pending = new Set<{ run(): void; reject(error: Error): void }>();

  function stop() {
    state = "stopped";
    const error = new Error("Session disconnected");
    for (const call of pending) call.reject(error);
    pending.clear();
  }

  socket.on("connect", () => { state = "waiting"; });
  socket.on("ready", (_, protocol) => {
    if (state !== "waiting") return;
    state = "ready";
    modern = protocol === version;
    for (const call of pending) call.run();
  });
  socket.on("denied", stop);
  socket.on("invalid", stop);
  socket.on("fatal", stop);
  socket.on("disconnect", stop);

  async function submit<T>(operation: Operation<T>): Promise<T> {
    if (state === "stopped") throw new Error("Session disconnected");
    if (state === "waiting" && pending.size >= 256) throw new Error("Session queue full");

    const deadline = Date.now() + timeout;
    return new Promise<T>((resolve, reject) => {
      const call = {
        reject(error: Error) {
          clearTimeout(timer);
          pending.delete(call);
          reject(error);
        },
        run() {
          clearTimeout(timer);
          const remaining = deadline - Date.now();
          if (remaining <= 0) return call.reject(new Error("RPC timed out"));
          if (!socket.connected) return call.reject(new Error("Session disconnected"));
          operation(modern, remaining).then(resolve, reject).finally(() => pending.delete(call));
        },
      };
      const timer = setTimeout(() => call.reject(new Error("RPC timed out")), timeout);
      pending.add(call);
      if (state === "ready") call.run();
    });
  }

  return { submit, stop };
}

type LegacyAck = (error: Error | null, message: string | null, result: unknown) => void;

function legacy(send: (ack: LegacyAck) => void) {
  return new Promise<unknown>((resolve, reject) => {
    send((error, message, result) => {
      if (error) reject(error);
      else if (message) reject(new Error(message));
      else resolve(result);
    });
  });
}

type Executor = (namespace: string, method: string, args: unknown[]) => Promise<unknown>;

function proxy<T extends object>(invoke: Executor): T {
  return new Proxy({} as T, {
    get(_, namespace) {
      if (typeof namespace !== "string" || namespace === "then") return;
      return new Proxy({}, {
        get(_, method) {
          if (typeof method !== "string" || method === "then") return;
          return (...args: unknown[]) => invoke(namespace, method, args);
        },
      });
    },
  });
}

export function createAPI(
  socket: Session,
  platform: Platform,
  handlers: UI,
  timeout = 60_000,
) {
  const { submit, stop } = queue(socket, timeout);
  socket.on("call", listener(ui, handlers));

  const server = remote(backend, (input) => submit(async (modern, ms) => {
    if (modern) return socket.timeout(ms).emitWithAck("call", input);
    const [kind] = input.args;
    if (input.namespace !== "logs" || input.method !== "clear" ||
        (kind !== "agent" && kind !== "syslog")) {
      throw new Error("Unsupported server method");
    }
    const value = await legacy((ack) => socket.timeout(ms).emit("clearLog", kind, ack));
    return { ok: true, value };
  }));

  const executor: Executor = (namespace, method, args) =>
    submit((_, ms) => legacy((ack) =>
      socket.timeout(ms).emit("rpc", namespace, method, args, ack),
    ));

  function mismatch(): never {
    throw new Error(`API unavailable on ${platform}`);
  }

  return {
    backend: server,
    stop,
    fruity: proxy<AsyncFruityRPC>(platform === "fruity" ? executor : mismatch),
    droid: proxy<AsyncDroidRPC>(platform === "droid" ? executor : mismatch),
  };
}
