export type TrafficAction = "read" | "start" | "stop";
export interface TrafficRecord { id: number; capturedAt: number; channel: string; method: string; direction: "js" | "native"; args: unknown }
export interface Traffic { available: boolean; active: boolean; expires: number; dropped: number; items: TrafficRecord[]; reason?: string }
export function script(action: TrafficAction): string {
  if (!["read", "start", "stop"].includes(action)) throw new Error("Unknown capture action");
  return `(${capture.toString()})(${JSON.stringify(action)})`;
}
function capture(action: TrafficAction): Traffic {
  // This function runs inside React Native's JavaScript runtime.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const root = globalThis as any;
  const key = "__igfBridgeSequence_v1", bridge = root.__fbBatchedBridge;
  if (!bridge || typeof bridge.enqueueNativeCall !== "function") return { available: false, active: false, expires: 0, dropped: 0, items: [], reason: "Legacy MessageQueue is unavailable. Bridgeless/JSI capture is not supported." };
  let state = root[key];
  if (state?.version === 1 && state.active && (Date.now() >= state.expires || bridge.__spy !== state.spy)) state.stop();
  if (action === "stop" && state?.version === 1) state.stop();
  if (action === "start" && !state?.active) {
    if (state && state.version !== 1) throw new Error("Capture state name is already in use");
    const descriptor = Object.getOwnPropertyDescriptor(bridge, "__spy"), previous = bridge.__spy;
    state = { version: 1, active: true, expires: Date.now()+60000, dropped: 0, items: [], bytes: 0, sequence: 0 };
    root[key] = state;
    function snapshot(value: unknown, depth = 0, seen = new Set(), budget = { left: 2048 }): unknown {
      if (budget.left <= 0) return "[limit]";
      budget.left--;
      if (value === null || typeof value === "boolean" || typeof value === "number") return value;
      if (typeof value === "string") { const size = Math.min(512, budget.left); budget.left -= Math.min(size, value.length); return value.length > size ? value.slice(0, size)+"…" : value; }
      if (typeof value !== "object") return `[${typeof value}]`;
      if (seen.has(value)) return "[circular]";
      if (depth >= 4) return "[depth limit]";
      seen.add(value);
      const result: Record<string, unknown> = Array.isArray(value) ? [] as unknown as Record<string, unknown> : {};
      for (const name of Object.keys(value).slice(0, 32)) {
        if (budget.left <= 0) { result["…"] = "[limit]"; break; }
        const property = Object.getOwnPropertyDescriptor(value, name);
        Object.defineProperty(result, name, { value: property && "value" in property ? snapshot(property.value, depth+1, seen, budget) : "[accessor]", enumerable: true });
      }
      seen.delete(value); return result;
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const spy = function(this: unknown, info: any) {
      if (state.active) try {
        if (Date.now() >= state.expires) state.stop();
        else if (!Array.isArray(info.args) || !info.args.some((value: unknown) => typeof value === "string" && value.startsWith("frida-callback:") || value && typeof value === "object" && typeof Object.getOwnPropertyDescriptor(value, "message")?.value === "string" && Object.getOwnPropertyDescriptor(value, "message")!.value.startsWith("frida-callback:"))) {
          const config = root.__fbBatchedBridgeConfig?.remoteModuleConfig;
          const module = info.type === 1 && Array.isArray(config) ? config[Number(info.module)] : undefined;
          const record = { id: ++state.sequence, capturedAt: Date.now(), channel: String(module?.[0] ?? info.module ?? "Callback"), method: String(module?.[2]?.[Number(info.method)] ?? info.method ?? "unknown"), direction: info.type === 1 ? "js" : "native", args: snapshot(info.args) };
          const size = JSON.stringify(record).length;
          state.items.push({ record, size }); state.bytes += size;
          while (state.items.length > 1000 || state.bytes > 1_000_000) { const removed = state.items.shift(); state.bytes -= removed.size; state.dropped++; }
        }
      } catch { /* Instrumentation must not interrupt app dispatch. */ }
      if (typeof previous === "function") return previous.call(this, info);
    };
    state.stop = () => {
      state.active = false;
      if (bridge.__spy === spy) { if (descriptor) Object.defineProperty(bridge, "__spy", descriptor); else delete bridge.__spy; }
      if (state.timer) clearTimeout(state.timer);
    };
    state.spy = spy;
    bridge.__spy = spy;
    state.timer = setTimeout(state.stop, 60000);
  }
  if (state?.version !== 1) return { available: true, active: false, expires: 0, dropped: 0, items: [] };
  if (state.active && Date.now() >= state.expires) state.stop();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return { available: true, active: state.active, expires: state.expires, dropped: state.dropped, items: state.items.map((item: any) => item.record) };
}
