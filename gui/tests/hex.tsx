import { createRoot } from "react-dom/client";
import HexView from "../src/components/shared/HexView";
import { useState } from "react";
import type { ByteSource } from "../src/lib/hex";

export function mount() {
  document.getElementById("root")!.style.display = "none";
  const host = document.createElement("div");
  host.style.height = "100vh";
  document.body.append(host);
  const source: ByteSource = { name: "large.bin", size: 2 ** 31 + 3, read: async (offset, length) => Uint8Array.from({ length }, (_, i) => (offset + i) % 256) };
  function Fixture() {
    const [shown, setShown] = useState(true);
    return <div className="flex h-full flex-col"><button onClick={() => setShown(!shown)}>Switch view</button><div hidden={!shown} className="min-h-0 flex-1"><HexView source={source} /></div></div>;
  }
  createRoot(host).render(<Fixture />);
}
