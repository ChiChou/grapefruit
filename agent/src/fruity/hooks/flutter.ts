import { callId } from "@/common/hooks/call-id.js";
import ObjC from "frida-objc-bridge";

import { toJS } from "@/fruity/bridge/object.js";

type Direction = "native" | "dart";
type ChannelType = "method" | "event" | "message";

const subject = "flutter";
const hooks: InvocationListener[] = [];
const hookedBlocks = new Set<string>();
let running = false;
const results = new Map<string, ObjC.Object>();

function getName(channel: ObjC.Object) {
  return channel.$ivars._name.toString();
}

export function start() {
  if (running || !available()) return;
  running = true;

  const {
    FlutterMethodChannel,
    FlutterBasicMessageChannel,
    FlutterEventChannel,
  } = ObjC.classes;

  const methodChannelHooks: Record<string, InvocationListenerCallbacks> = {
    "- setMethodCallHandler:": {
      onEnter(args) {
        const handler = args[2];
        if (handler.isNull()) return;

        const name = getName(new ObjC.Object(args[0]));

        ObjC.bind(new ObjC.Object(handler), { name });
        hookBlock(handler, {
          onEnter(args) {
            const ctx = ObjC.getBoundData(new ObjC.Object(args[0])) as
              | { name: string }
              | undefined;
            if (!ctx?.name) return;
            const call = new ObjC.Object(args[1]);
            const method = call.method().toString();
            let jsArgs: unknown;

            try {
              jsArgs = toJS(call.arguments());
            } catch (_) {}

            const id = callId();
            emit("method", "dart", ctx.name, { method, args: jsArgs, callId: id, phase: "request", expectsReply: !args[2].isNull() });

            const result = args[2];
            if (!result.isNull()) {
              bindResult(result, ctx.name, method, "native", id);
              hookBlock(result, resultHook);
            }
          },
        });
      },
    },
    "- invokeMethod:arguments:result:": {
      onEnter(args) {
        const name = getName(new ObjC.Object(args[0]));
        const method = new ObjC.Object(args[2]).toString();
        const a = args[3].isNull() ? null : toJS(new ObjC.Object(args[3]));
        const result = args[4];

        const id = callId();
        emit("method", "native", name, { method, args: a, callId: id, phase: "request", expectsReply: !result.isNull() });

        if (!result.isNull()) {
          bindResult(result, name, method, "dart", id);
          hookBlock(result, resultHook);
        }
      },
    },
    "- invokeMethod:arguments:": {
      onEnter(args) {
        const name = getName(new ObjC.Object(args[0]));
        const method = new ObjC.Object(args[2]).toString();
        const a = args[3].isNull() ? null : toJS(new ObjC.Object(args[3]));

        emit("method", "native", name, { method, args: a, callId: callId(), phase: "request", expectsReply: false });
      },
    },
  };

  for (const [sel, cb] of Object.entries(methodChannelHooks)) {
    hooks.push(
      Interceptor.attach(FlutterMethodChannel[sel].implementation, cb),
    );
  }

  if (FlutterBasicMessageChannel) {
    const messageChannelHooks: Record<string, InvocationListenerCallbacks> = {
      "- setMessageHandler:": {
        onEnter(args) {
          const handler = args[2];
          if (handler.isNull()) return;

          const name = getName(new ObjC.Object(args[0]));

          ObjC.bind(new ObjC.Object(handler), { name });
          hookBlock(handler, {
            onEnter(args) {
              const ctx = ObjC.getBoundData(new ObjC.Object(args[0])) as
                | { name: string }
                | undefined;
              if (!ctx?.name) return;
              let msg: unknown;
              try {
                msg = args[1].isNull() ? null : toJS(new ObjC.Object(args[1]));
              } catch (_) {}
              emit("message", "dart", ctx.name, { args: msg });
            },
          });
        },
      },
      "- sendMessage:": {
        onEnter(args) {
          const name = getName(new ObjC.Object(args[0]));
          let msg: unknown;
          try {
            msg = args[2].isNull() ? null : toJS(new ObjC.Object(args[2]));
          } catch (_) {}
          emit("message", "native", name, { args: msg });
        },
      },
      "- sendMessage:reply:": {
        onEnter(args) {
          const name = getName(new ObjC.Object(args[0]));
          let msg: unknown;
          try {
            msg = args[2].isNull() ? null : toJS(new ObjC.Object(args[2]));
          } catch (_) {}
          emit("message", "native", name, { args: msg });
        },
      },
    };

    for (const [sel, cb] of Object.entries(messageChannelHooks)) {
      hooks.push(
        Interceptor.attach(FlutterBasicMessageChannel[sel].implementation, cb),
      );
    }
  }

  if (FlutterEventChannel) {
    hooks.push(
      Interceptor.attach(
        FlutterEventChannel["- setStreamHandler:"].implementation,
        {
          onEnter(args) {
            const handler = args[2];
            if (handler.isNull()) return;

            const name = getName(new ObjC.Object(args[0]));
            const handlerObj = new ObjC.Object(handler);
            ObjC.bind(handlerObj, { name });
            hookStreamHandler(handlerObj);
          },
        },
      ),
    );
  }
}

type ResultContext = { name: string; method: string; dir: Direction; callId?: string; complete?: boolean };
function bindResult(pointer: NativePointer, name: string, method: string, dir: Direction, id: string) {
  const block = new ObjC.Object(pointer);
  const previous = ObjC.getBoundData(block) as ResultContext | undefined;
  // A reused outstanding callback cannot identify which invocation completed.
  ObjC.bind(block, { name, method, dir, callId: previous?.complete === false ? undefined : id, complete: false });
  results.set(pointer.toString(), block);
  if (results.size > 4096) { const oldest = results.keys().next().value!; ObjC.unbind(results.get(oldest)!); results.delete(oldest); }
}
const resultHook: InvocationListenerCallbacks = {
  onEnter(args) {
    const ctx = ObjC.getBoundData(new ObjC.Object(args[0])) as
      | ResultContext
      | undefined;
    if (!ctx?.name) return;
    let res: unknown;
    try {
      res = args[1].isNull() ? null : toJS(new ObjC.Object(args[1]));
    } catch (_) {}
    emit("method", ctx.dir, ctx.name, { method: ctx.method, result: res, callId: ctx.complete ? undefined : ctx.callId, phase: "result" });
    ctx.complete = true;
    results.delete(args[0].toString());
    ObjC.unbind(new ObjC.Object(args[0]));
  },
};

export function stop() {
  for (const hook of hooks) {
    hook.detach();
  }
  hooks.length = 0;
  hookedBlocks.clear();
  for (const block of results.values()) ObjC.unbind(block);
  results.clear();
  running = false;
}

export function status(): boolean {
  return running;
}

export function available() {
  if (!ObjC.available) return false;
  const engine = Process.findModuleByName("Flutter");
  return Boolean(engine && ObjC.classes.FlutterMethodChannel);
}

function hookStreamHandler(handler: ObjC.Object) {
  const selectors = [
    { sel: "- onListenWithArguments:eventSink:", method: "listen" },
    { sel: "- onCancelWithArguments:", method: "cancel" },
  ] as const;

  for (const { sel, method } of selectors) {
    const m = (handler.$class as Record<string, ObjC.ObjectMethod>)[sel];
    if (!m) continue;
    const key = m.implementation.strip().toString();
    if (hookedBlocks.has(key)) continue;
    hookedBlocks.add(key);
    hooks.push(
      Interceptor.attach(m.implementation, {
        onEnter(args) {
          const ctx = ObjC.getBoundData(new ObjC.Object(args[0])) as
            | { name: string }
            | undefined;
          if (!ctx?.name) return;
          let a: unknown;
          try {
            a = args[2].isNull() ? null : toJS(new ObjC.Object(args[2]));
          } catch (_) {}
          emit("event", "dart", ctx.name, { method, args: a });
        },
      }),
    );
  }
}

function hookBlock(
  block: NativePointer,
  callbacks: InvocationListenerCallbacks,
) {
  const invoke = block.add(Process.pointerSize + 8).readPointer();
  const key = invoke.strip().toString();
  if (hookedBlocks.has(key)) return;
  hookedBlocks.add(key);
  hooks.push(Interceptor.attach(invoke, callbacks));
}

function emit(
  type: ChannelType,
  dir: Direction,
  channel: string,
  detail: Record<string, unknown>,
) {
  if (running) send({ subject, type, dir, channel, capturedAt: Date.now(), ...detail });
}
