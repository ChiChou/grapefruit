import { inspector, type Bytes, type Completion, type Properties, type Value } from "./console.js";

const bridges = ["ObjC", "Swift", "Java"] as const;

interface PingbackMessage {
  filename: string;
  source: string;
}

function loadBridge(name: (typeof bridges)[number]) {
  let bridge: unknown;

  send({ subject: "frida:load-bridge", name });
  recv("frida:bridge-loaded", (message: PingbackMessage) => {
    bridge = Script.evaluate(
      `/frida/bridges/${message.filename}`,
      "(function () { " +
        [
          message.source,
          `Object.defineProperty(globalThis, '${name}', { value: bridge });`,
          `return bridge;`,
        ].join("\n") +
        " })();",
    );
  }).wait();

  return bridge;
}

function init() {
  for (const name of bridges) {
    Object.defineProperty(globalThis, name, {
      enumerable: true,
      configurable: true,
      get: () => loadBridge(name),
    });
  }
}

let initialized = false;
const inspect = inspector();

function invoke<T>(op: string, input: unknown, extra: unknown = ""): T {
  const result = JSON.parse(inspect(op, input, extra));
  if (result.error) throw new Error(result.error);
  return result;
}

export function evaluate(source: string, name = "userscript"): { value: Value; exception: boolean } {
  if (typeof source !== "string" || source.length > 200000) throw new Error("Script exceeds 200,000 characters");
  if (!initialized) {
    init();
    initialized = true;
  }
  try {
    return { ...invoke<{ value: Value }>("capture", Script.evaluate(name, source)), exception: false };
  } catch (error) {
    return { ...invoke<{ value: Value }>("capture", error), exception: true };
  }
}

export function properties(id: string, start = 0): Properties {
  return invoke("properties", id, start);
}

export function getter(id: string, key: string, symbol: boolean): { value: Value } {
  return invoke("getter", id, JSON.stringify({ key, symbol }));
}

export function valueText(id: string): { text: string; encoding: "json" } {
  return invoke("text", id);
}

export function bytes(id: string, start = 0): Bytes {
  return invoke("bytes", id, start);
}

export function complete(code: string): Completion {
  return invoke("complete", code);
}

export function clearValues(): void {
  invoke("clear", "");
}
