import type { SessionSocket } from "../types.ts";
import type { Writer } from "../lib/log.ts";
import { backend, listener, remote, ui, version } from "./contract.ts";

export function bind(socket: SessionSocket, logger: Pick<Writer, "empty">) {
  const receive = listener(backend, {
    logs: {
      async clear(kind) {
        await logger.empty(kind);
        return true;
      },
    },
  });
  socket.on("call", receive);
  socket.on("clearLog", (kind, ack) => {
    if (typeof ack !== "function") return;
    receive({ namespace: "logs", method: "clear", args: [kind] }, (reply) => {
      if (reply.ok) ack(null, reply.value);
      else ack(reply.message, null);
    });
  });

  if (socket.handshake.auth?.protocol !== version) return;
  const pending = new Set<(error: Error) => void>();
  socket.once("disconnect", () => {
    for (const reject of pending) reject(new Error("Session disconnected"));
    pending.clear();
    delete socket.data.ui;
  });
  socket.data.ui = remote(ui, (input) => {
    if (!socket.connected) return Promise.reject(new Error("Session disconnected"));
    return new Promise((resolve, reject) => {
      pending.add(reject);
      socket.timeout(10_000).emitWithAck("call", input)
        .then(resolve, reject)
        .finally(() => pending.delete(reject));
    });
  });
}
