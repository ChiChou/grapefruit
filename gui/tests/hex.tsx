import { createRoot } from "react-dom/client";
import HexView from "../src/components/shared/HexView";
import { useState } from "react";
import type { ByteSource } from "../src/lib/hex";
import { apply } from "../../agent/src/common/patch";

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

export function editor() {
  document.getElementById("root")!.style.display = "none";
  const host = document.createElement("div");
  host.style.height = "100vh";
  document.body.append(host);
  function Fixture() {
    const [data, setData] = useState(() => Uint8Array.from({ length: 256 }, (_, i) => i));
    const [fail, setFail] = useState(false);
    const [writes, setWrites] = useState(0);
    return <div className="flex h-full flex-col"><button onClick={() => setFail(!fail)}>Fail commits: {String(fail)}</button><output>Writes: {writes}</output><div className="min-h-0 flex-1"><HexView data={data} onCommit={async (patches) => {
      if (fail) throw new Error("Fixture write rejected");
      setData(apply(data, patches)); setWrites((value) => value + 1);
    }} /></div></div>;
  }
  createRoot(host).render(<Fixture />);
}
