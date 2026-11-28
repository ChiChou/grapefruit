import { decode, type Pixels } from "./apple-image";

interface Request {
  data: ArrayBuffer;
  name: string;
}

self.onmessage = async ({ data: request }: MessageEvent<Request>) => {
  try {
    const result = await decode(new Uint8Array(request.data), request.name);
    if (!result) {
      self.postMessage({ result: null });
      return;
    }
    const message: Pixels = result;
    self.postMessage({ result: message }, { transfer: [message.rgba.buffer] });
  } catch (error) {
    self.postMessage({ error: error instanceof Error ? error.message : String(error) });
  }
};
