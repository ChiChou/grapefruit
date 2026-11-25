export interface ThreadInfo {
  id: number;
  name: string | null;
  state: string;
  pc: string;
  symbol: string | null;
  moduleName: string | null;
}

export function list(): ThreadInfo[] {
  return Process.enumerateThreads().map((t) => {
    const sym = DebugSymbol.fromAddress(t.context.pc);
    return {
      id: t.id,
      name: t.name ?? null,
      state: t.state,
      pc: t.context.pc.toString(),
      symbol: sym.name,
      moduleName: sym.moduleName,
    };
  });
}

export interface Frame {
  address: string;
  name: string | null;
  module: string | null;
}

export interface Call extends Frame { count: number }
export interface Trace {
  id: number;
  threadId: number;
  active: boolean;
  startedAt: number;
  stoppedAt: number | null;
  duration: number;
  reason: "running" | "stopped" | "timeout" | "limit";
  total: number;
  truncated: boolean;
  calls: Call[];
}

const MAX_TARGETS = 4096;
const MAX_CALLS = 1000000;
let sequence = 0;
let current: (Omit<Trace, "calls"> & { calls: Map<string, number>; symbols: Map<string, Frame> }) | null = null;
let timer: ReturnType<typeof setTimeout> | null = null;

function frame(address: NativePointer): Frame {
  const symbol = DebugSymbol.fromAddress(address);
  return { address: address.toString(), name: symbol.name, module: symbol.moduleName };
}

function thread(id: number) {
  if (!Number.isSafeInteger(id) || id <= 0) throw new Error("Invalid thread ID");
  const value = Process.enumerateThreads().find((item) => item.id === id);
  if (!value) throw new Error("Thread has exited");
  return value;
}

export function stack(id: number, fuzzy = false): Frame[] {
  return Thread.backtrace(thread(id).context, fuzzy ? Backtracer.FUZZY : Backtracer.ACCURATE).map(frame);
}

export function trace(): Trace | null {
  if (!current) return null;
  const { calls, symbols, ...info } = current;
  return { ...info, calls: [...calls].sort((a, b) => b[1] - a[1]).map(([address, count]) => {
    let symbol = symbols.get(address);
    if (!symbol) { symbol = frame(ptr(address)); symbols.set(address, symbol); }
    return { ...symbol, count };
  }) };
}

function finish(reason: Trace["reason"]) {
  if (!current?.active) return;
  current.active = false;
  current.reason = reason;
  current.stoppedAt = Date.now();
  if (timer) clearTimeout(timer);
  timer = null;
  Stalker.unfollow(current.threadId);
  Stalker.flush();
  setTimeout(() => Stalker.garbageCollect(), 100);
}

export function start(id: number, duration = 5000): Trace {
  if (current?.active) throw new Error("Stop the active trace first");
  if (!Number.isFinite(duration) || duration < 500 || duration > 30000) throw new Error("Trace duration must be 500–30000 ms");
  thread(id);
  if (id === Process.getCurrentThreadId()) throw new Error("Cannot trace the agent thread");
  const run = { id: ++sequence, threadId: id, active: true, startedAt: Date.now(), stoppedAt: null, duration, reason: "running" as Trace["reason"], total: 0, truncated: false, calls: new Map<string, number>(), symbols: new Map<string, Frame>() };
  current = run;
  try {
    Stalker.follow(id, {
      events: { call: true, ret: false, exec: false, block: false, compile: false },
      onCallSummary(summary) {
        if (current !== run) return;
        for (const [address, count] of Object.entries(summary)) {
          const previous = run.calls.get(address) ?? 0;
          const available = Math.max(0, MAX_CALLS - run.total);
          const accepted = Math.min(count, available);
          if ((!previous && run.calls.size >= MAX_TARGETS) || accepted < count) run.truncated = true;
          if (previous || run.calls.size < MAX_TARGETS) run.calls.set(address, previous + accepted);
          run.total += accepted;
          if (run.truncated) { setImmediate(() => { if (current === run) finish("limit"); }); break; }
        }
      },
    });
  } catch (error) { current = null; throw error; }
  timer = setTimeout(() => { if (current === run) finish("timeout"); }, duration);
  return trace()!;
}

export function stop(id?: number): Trace | null {
  if (id !== undefined && current?.id !== id) throw new Error("Trace has changed");
  finish("stopped");
  return trace();
}
