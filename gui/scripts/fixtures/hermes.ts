/** Minimal Hermes v96 function: return 42, with an optional string inventory. */
export function hermes(strings = ["main"]): ArrayBuffer {
  const encoded = strings.map((value) => new TextEncoder().encode(value));
  if (!encoded.length || encoded.some((value) => value.length > 254)) throw new Error("Fixture strings must fit small entries");
  const storage = 148 + encoded.length * 4;
  const size = encoded.reduce((sum, value) => sum + value.length, 0);
  const code = (storage + size + 3) & ~3;
  const debug = (code + 5 + 3) & ~3;
  const data = new Uint8Array(debug + 28);
  const view = new DataView(data.buffer);
  view.setBigUint64(0, 0x1f1903c103bc1fc6n, true);
  view.setUint32(8, 96, true);
  view.setUint32(32, data.length, true);
  view.setUint32(40, 1, true);
  view.setUint32(44, 1, true);
  view.setUint32(52, encoded.length, true);
  view.setUint32(60, size, true);
  view.setUint32(104, debug, true);
  view.setUint32(128, code | (1 << 25), true);
  view.setUint32(132, 5, true);
  view.setUint32(136, 1 << 25, true);
  view.setUint32(144, encoded.length, true);
  let offset = 0;
  encoded.forEach((value, i) => {
    view.setUint32(148 + i * 4, (offset << 1) | (value.length << 24), true);
    data.set(value, storage + offset);
    offset += value.length;
  });
  data.set([110, 0, 42, 92, 0], code);
  return data.buffer;
}
