/** Minimal Hermes v96 function: return 42, with an optional string inventory. */
export function hermes(strings = ["main"], bodies = [[110, 0, 42, 92, 0]], array: number[] = []): ArrayBuffer {
  const encoded = strings.map((value) => new TextEncoder().encode(value));
  if (!encoded.length || encoded.some((value) => value.length > 254)) throw new Error("Fixture strings must fit small entries");
  if (bodies.length > strings.length) throw new Error("Each fixture function needs a name");
  const kinds = 128 + bodies.length * 16;
  const entries = kinds + 4;
  const storage = entries + encoded.length * 4;
  const size = encoded.reduce((sum, value) => sum + value.length, 0);
  const arrays = (storage + size + 3) & ~3;
  const code = (arrays + array.length + 3) & ~3;
  const debug = (code + bodies.reduce((sum, body) => sum + body.length, 0) + 3) & ~3;
  const data = new Uint8Array(debug + 28);
  const view = new DataView(data.buffer);
  view.setBigUint64(0, 0x1f1903c103bc1fc6n, true);
  view.setUint32(8, 96, true);
  view.setUint32(32, data.length, true);
  view.setUint32(40, bodies.length, true);
  view.setUint32(44, 1, true);
  view.setUint32(52, encoded.length, true);
  view.setUint32(60, size, true);
  view.setUint32(80, array.length, true);
  data.set(array, arrays);
  view.setUint32(104, debug, true);
  let address = code;
  bodies.forEach((body, i) => {
    view.setUint32(128 + i * 16, address | (1 << 25), true);
    view.setUint32(132 + i * 16, body.length | (i << 15), true);
    view.setUint32(136 + i * 16, 1 | (1 << 25), true);
    data.set(body, address);
    address += body.length;
  });
  view.setUint32(kinds, encoded.length, true);
  let offset = 0;
  encoded.forEach((value, i) => {
    view.setUint32(entries + i * 4, (offset << 1) | (value.length << 24), true);
    data.set(value, storage + offset);
    offset += value.length;
  });
  return data.buffer;
}

/** Registers two Metro factories through __d, with an explicit dependency. */
export function metro(): ArrayBuffer {
  const global = [48, 0, 55, 1, 0, 0, 4, 0, 50, 2, 118, 6,
    100, 3, 2, 1, 0, 110, 4, 0, 5, 5, 1, 0, 1, 0, 0, 0,
    85, 7, 1, 6, 3, 4, 5,
    100, 3, 2, 2, 0, 110, 4, 1, 7, 5, 0, 0,
    85, 7, 1, 6, 3, 4, 5, 92, 7];
  const factory = [108, 0, 4, 50, 1, 100, 2, 1, 3, 0, 59, 0, 2, 0, 3, 0, 92, 2];
  const data = hermes(["global", "first", "second", "answer", "__d"], [global, factory, [110, 0, 7, 92, 0], [110, 0, 42, 92, 0]], [0x71, 1, 0, 0, 0]);
  const view = new DataView(data);
  for (let i = 0; i < 4; i++) {
    view.setUint32(136 + i * 16, 8 | (1 << 25), true);
    if (i) view.setUint32(128 + i * 16, (view.getUint32(128 + i * 16, true) & 0x1ffffff) | (6 << 25), true);
  }
  return data;
}
