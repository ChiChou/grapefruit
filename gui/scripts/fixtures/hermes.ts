/** Minimal Hermes v96 function: return 42. */
export function hermes(): ArrayBuffer {
  const data = new Uint8Array(192);
  const view = new DataView(data.buffer);
  view.setBigUint64(0, 0x1f1903c103bc1fc6n, true);
  view.setUint32(8, 96, true);
  view.setUint32(32, data.length, true);
  view.setUint32(40, 1, true);
  view.setUint32(44, 1, true);
  view.setUint32(52, 1, true);
  view.setUint32(60, 4, true);
  view.setUint32(104, 164, true);
  view.setUint32(128, 156 | (1 << 25), true);
  view.setUint32(132, 5, true);
  view.setUint32(136, 1 << 25, true);
  view.setUint32(144, 1, true);
  view.setUint32(148, 4 << 24, true);
  data.set(new TextEncoder().encode("main"), 152);
  data.set([110, 0, 42, 92, 0], 156);
  return data.buffer;
}
