/** Minimal Hermes v96 function: return 42, with an optional string inventory. */
export function hermes(strings = ["main"], bodies = [[110, 0, 42, 92, 0]]): ArrayBuffer {
  const encoded = strings.map((value) => new TextEncoder().encode(value));
  if (!encoded.length || encoded.some((value) => value.length > 254)) throw new Error("Fixture strings must fit small entries");
  if (bodies.length > strings.length) throw new Error("Each fixture function needs a name");
  const kinds = 128 + bodies.length * 16;
  const entries = kinds + 4;
  const storage = entries + encoded.length * 4;
  const size = encoded.reduce((sum, value) => sum + value.length, 0);
  const code = (storage + size + 3) & ~3;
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
