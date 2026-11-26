import { layout } from "./archive-graph";
import type { Archive } from "./keyed-archive";

self.onmessage = (event: MessageEvent<{ request: number; archive: Archive; ids: number[] }>) => {
  const { request, archive, ids } = event.data;
  try {
    self.postMessage({ request, graph: layout(archive, ids, true) });
  } catch (error) {
    self.postMessage({ request, error: String(error) });
  }
};
