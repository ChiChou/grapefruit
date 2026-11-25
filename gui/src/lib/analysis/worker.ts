export function client(worker: Worker) {
  let next = 0;
  let closed = false;
  const pending = new Map<number, { resolve(value: unknown): void; reject(error: Error): void }>();
  const fail = (error: Error) => {
    for (const request of pending.values()) request.reject(error);
    pending.clear();
  };
  worker.onmessage = ({ data }: MessageEvent<{ id: number; ok: boolean; result?: unknown; error?: string }>) => {
    const request = pending.get(data.id);
    if (!request) return;
    pending.delete(data.id);
    if (data.ok) request.resolve(data.result);
    else request.reject(new Error(data.error || "Analysis failed"));
  };
  worker.onerror = (event) => {
    closed = true;
    worker.terminate();
    fail(new Error(event.message || "Analysis worker failed"));
  };
  return {
    call<T>(message: Record<string, unknown>, transfer: Transferable[] = []): Promise<T> {
      if (closed) return Promise.reject(new Error("Analysis closed"));
      return new Promise((resolve, reject) => {
        const id = next++;
        pending.set(id, { resolve: (value) => resolve(value as T), reject });
        try { worker.postMessage({ ...message, id }, transfer); }
        catch (error) { pending.delete(id); reject(error); }
      });
    },
    dispose() {
      closed = true;
      worker.terminate();
      fail(new DOMException("Analysis closed", "AbortError"));
    },
  };
}
