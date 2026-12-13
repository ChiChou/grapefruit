import type { Socket } from "socket.io-client";

import type {
  RemoteRPC,
  RPCRoute as FruityRPCRoute,
} from "@agent/fruity/registry";

import type { RPCRoute as DroidRPCRoute } from "@agent/droid/registry";

import type {
  ServerToClientEvents as SessionClientEvents,
  ClientToServerEvents as SessionServerEvents,
} from "../../../src/rpc/events.ts";
export type { SessionClientEvents, SessionServerEvents };
export * from "../../../src/rpc/events.ts";
import {
  backend, listener, remote, ui, version,
  type Remote, type Handlers,
} from "../../../src/rpc/contract.ts";

export { version };

export type AsyncFruityRPC = RemoteRPC<FruityRPCRoute>;
export type AsyncDroidRPC = RemoteRPC<DroidRPCRoute>;

/**
 * Shared RPC surface across both platforms.
 * Includes common modules and runtime inspectors with matching platform APIs.
 */
export type CommonRPC = Pick<
  AsyncFruityRPC,
  "il2cpp" | "symbol" | "memory" | "native" | "sqlite" | "script" | "syslog" | "rn" | "flutter" | "crypto"
> & Pick<AsyncDroidRPC, "info" | "hierarchy">;

type Platform = "fruity" | "droid";

type Session = Socket<SessionClientEvents, SessionServerEvents>;
type Operation<T> = (modern: boolean, timeout: number) => Promise<T>;

function queue(socket: Session, timeout: number) {
  let ready = false;
  let modern = false;
  let stopped = false;
  const waiting = new Set<() => void>();
  const pending = new Set<(error: Error) => void>();

  function stop() {
    ready = false;
    stopped = true;
    const error = new Error("Session disconnected");
    for (const reject of pending) reject(error);
    pending.clear();
    waiting.clear();
  }

  socket.on("connect", () => { stopped = false; });
  socket.on("ready", (_, protocol) => {
    if (stopped) return;
    modern = protocol === version;
    ready = true;
    for (const run of waiting) run();
    waiting.clear();
  });
  socket.on("denied", stop);
  socket.on("invalid", stop);
  socket.on("fatal", stop);
  socket.on("disconnect", stop);

  function submit<T>(operation: Operation<T>): Promise<T> {
    if (stopped) return Promise.reject(new Error("Session disconnected"));
    if (!ready && waiting.size >= 256) return Promise.reject(new Error("Session queue full"));
    const deadline = Date.now() + timeout;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => fail(new Error("RPC timed out")), timeout);
      function cleanup() {
        clearTimeout(timer);
        pending.delete(fail);
        waiting.delete(run);
      }
      function fail(error: Error) {
        cleanup();
        reject(error);
      }
      function run() {
        const remaining = deadline - Date.now();
        if (remaining <= 0) return fail(new Error("RPC timed out"));
        if (!socket.connected) return fail(new Error("Session disconnected"));
        operation(modern, remaining).then((value) => {
          cleanup();
          resolve(value);
        }, fail);
      }
      pending.add(fail);
      if (ready) run();
      else waiting.add(run);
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

function createProxy<T extends object>(executor: Executor): T {
  return new Proxy({} as T, {
    get(_target, namespace: string) {
      if (typeof namespace !== "string" || namespace === "then") return;
      return new Proxy(
        {},
        {
          get(_nsTarget, method: string) {
            if (typeof method !== "string" || method === "then") return;
            return (...args: unknown[]) => executor(namespace, method, args);
          },
        },
      );
    },
  });
}

export type Backend = Remote<typeof backend>;
export type UI = Handlers<typeof ui>;

export interface PlatformAPIs {
  backend: Backend;
  stop: () => void;
  fruity: AsyncFruityRPC;
  droid: AsyncDroidRPC;
}

/**
 * Create platform-specific RPC APIs.
 * Returns both fruity and droid typed endpoints.
 * Only the matching platform's API actually works - the other throws on access.
 */
export function createAPI(
  socket: Session,
  platform: Platform,
  handlers: UI,
  timeout = 60_000,
): PlatformAPIs {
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

  function endpoint<T extends object>(expected: Platform): T {
    return createProxy<T>(expected === platform ? executor : () => {
      throw new Error(`Cannot use ${expected} API when connected to ${platform} platform`);
    });
  }

  return { backend: server, stop, fruity: endpoint("fruity"), droid: endpoint("droid") };
}
