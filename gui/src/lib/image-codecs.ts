interface Exports {
  memory: WebAssembly.Memory;
  input_alloc: (len: number) => number;
  output_ptr: () => number;
  output_len: () => number;
  decode_lzfse: (len: number, limit: number) => number;
  decode_astc: (len: number, width: number, height: number) => number;
}

let exports: Promise<Exports> | null = null;

async function load(): Promise<Exports> {
  exports ??= fetch("/image-codecs/codecs.wasm")
    .then((response) => {
      if (!response.ok) throw new Error(`Unable to load image codecs (${response.status})`);
      return response.arrayBuffer();
    })
    .then(async (data) => {
      const { instance } = await WebAssembly.instantiate(data);
      return instance.exports as unknown as Exports;
    });
  return exports;
}

async function run(
  input: Uint8Array,
  decode: (ex: Exports) => number,
): Promise<Uint8Array<ArrayBuffer>> {
  const ex = await load();
  const ptr = ex.input_alloc(input.byteLength);
  if (!ptr && input.byteLength) throw new Error("Image codec allocation failed");
  new Uint8Array(ex.memory.buffer, ptr, input.byteLength).set(input);
  const status = decode(ex);
  if (status) throw new Error(`Image codec failed (${status})`);
  const output = new Uint8Array(ex.memory.buffer, ex.output_ptr(), ex.output_len());
  return output.slice();
}

export function lzfse(input: Uint8Array, limit: number): Promise<Uint8Array<ArrayBuffer>> {
  return run(input, (ex) => ex.decode_lzfse(input.byteLength, limit));
}

export function astc(
  input: Uint8Array,
  width: number,
  height: number,
): Promise<Uint8Array<ArrayBuffer>> {
  return run(input, (ex) => ex.decode_astc(input.byteLength, width, height));
}
