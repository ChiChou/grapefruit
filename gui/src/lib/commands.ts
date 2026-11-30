export interface Source { workspace: string; view: string; capturedAt: number; pid?: number }
export interface Commands {
  "scratchpad.append": { code: string; language: "javascript" };
}
export type Result = { status: "staged"; destination: string } | { status: "rejected"; reason: string };
export interface Message<K extends keyof Commands> { id: string; type: K; source: Source; payload: Commands[K] }
type Handler<K extends keyof Commands> = (message: Message<K>) => Result | Promise<Result>;

export class Router {
  private handlers = new Map<keyof Commands, unknown>();
  private receipts = new Map<string, { input: string; result: Promise<Result>; pending: boolean }>();
  private active = true;
  readonly workspace: string;
  constructor(workspace: string) { this.workspace = workspace; }
  start() { this.active = true; }
  stop() { this.active = false; }
  register<K extends keyof Commands>(type: K, handler: Handler<K>) {
    if (this.handlers.has(type)) throw new Error(`Handler already registered: ${type}`);
    this.handlers.set(type, handler);
    return () => { if (this.handlers.get(type) === handler) this.handlers.delete(type); };
  }
  async send<K extends keyof Commands>(message: Message<K>): Promise<Result> {
    if (!this.active || message.source.workspace !== this.workspace) return { status: "rejected", reason: "The source workspace is no longer active." };
    if (!message.id || !message.source.view || !Number.isFinite(message.source.capturedAt)) return { status: "rejected", reason: "Missing transfer identity or provenance." };
    if (message.type === "scratchpad.append") {
      const payload = message.payload as Commands["scratchpad.append"];
      if (typeof payload.code !== "string" || !payload.code.trim() || payload.code.length > 200000 || payload.language !== "javascript") return { status: "rejected", reason: "Expected JavaScript code of at most 200,000 characters." };
    }
    const input = JSON.stringify(message);
    const receipt = this.receipts.get(message.id);
    if (receipt) return receipt.input === input ? receipt.result : { status: "rejected", reason: "Transfer ID was reused with different content." };
    const handler = this.handlers.get(message.type) as Handler<K> | undefined;
    if (!handler) return { status: "rejected", reason: "No destination is available for this transfer." };
    if (this.receipts.size >= 256) {
      const oldest = [...this.receipts].find(([, value]) => !value.pending);
      if (!oldest) return { status: "rejected", reason: "Too many transfers are pending." };
      this.receipts.delete(oldest[0]);
    }
    const entry = { input, result: Promise.resolve<Result>({ status: "rejected", reason: "Transfer not started." }), pending: true };
    entry.result = Promise.resolve().then(() => {
      if (!this.active) return { status: "rejected", reason: "The source workspace is no longer active." } as Result;
      return handler(message);
    }).catch((error: unknown): Result => ({ status: "rejected", reason: error instanceof Error ? error.message : "Transfer failed." })).finally(() => { entry.pending = false; });
    this.receipts.set(message.id, entry);
    return entry.result;
  }
}
