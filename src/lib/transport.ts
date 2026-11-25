import RemoteStreamController from "frida-remote-stream";
import { Readable } from "node:stream";
import type { StreamingApi } from "hono/utils/stream";
import type { Device, ScriptExports, ScriptMessageHandler } from "./xvii.ts";
import { agent } from "./assets.ts";

type TransportScript = {
  exports: ScriptExports;
  unload: () => Promise<void>;
  message: { connect: (handler: ScriptMessageHandler) => void };
  post: (message: object, data?: Buffer | null) => void;
};

export class Transport {
  private closing: Promise<void> | null = null;
  public readonly script: TransportScript;
  public readonly session: { detach: () => Promise<void> };
  public readonly controller: RemoteStreamController;

  constructor(
    script: TransportScript,
    session: { detach: () => Promise<void> },
    controller: RemoteStreamController,
  ) {
    this.script = script;
    this.session = session;
    this.controller = controller;
  }

  close(): Promise<void> {
    return (this.closing ??= (async () => {
      try {
        await this.script.unload();
      } finally {
        await this.session.detach();
      }
    })());
  }

  /** Pull a remote stream and pipe it into a Hono streaming response. */
  async pipe(streamer: StreamingApi, pull: () => Promise<void>): Promise<void> {
    let incoming: Readable | undefined;
    let receive: (value: Readable) => void = () => {};
    const done = new Promise<void>((resolve, reject) => {
      receive = (value) => {
        incoming = value;
        (async () => {
          for await (const chunk of value) await streamer.write(chunk);
        })().then(resolve, reject);
      };
      this.controller.events.once("stream", receive);
      const abort = () => {
        incoming?.destroy();
        reject(new Error("Download cancelled"));
      };
      streamer.onAbort(abort);
      if (streamer.aborted) abort();
    });
    try {
      await Promise.all([done, streamer.aborted ? Promise.resolve() : pull()]);
    } finally {
      this.controller.events.off("stream", receive);
      incoming?.destroy();
      await this.close();
    }
  }
}

export async function create(device: Device, pid: number): Promise<Transport> {
  const agentSource = await agent("transport");
  const session = await device.attach(pid);
  let script;
  try {
    script = await session.createScript(agentSource);
    await script.load();
  } catch (error) {
    await session.detach();
    throw error;
  }

  const controller = new RemoteStreamController();
  controller.events.on("send", ({ stanza, data }) => {
    script.post(
      {
        type: "+stream",
        payload: stanza,
      },
      data,
    );
  });

  script.message.connect((message, data) => {
    if (message.type === "send") {
      const stanza = message.payload as {
        payload: { [key: string]: any };
        name: string;
      };
      if (stanza.name === "+stream") {
        controller.receive({
          stanza: stanza.payload,
          data,
        });
      }
    }
  });

  return new Transport(script, session, controller);
}
