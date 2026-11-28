import { useCallback, useEffect, useRef, useState } from "react";
import type { IDockviewPanelProps } from "dockview";
import { Minus, Plus, Scan } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useSession } from "@/context/SessionContext";
import { decodeImage } from "@/lib/image-preview";
import type { Pixels } from "@/lib/apple-image";

interface Params {
  path: string;
}

export function KtxPreviewTab({ params }: IDockviewPanelProps<Params>) {
  const { pid, device } = useSession();
  const [pixels, setPixels] = useState<Pixels | null>(null);
  const [error, setError] = useState("");
  const [zoom, setZoom] = useState(1);
  const host = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const name = params.path.split("/").at(-1) || "Texture";

  const fit = useCallback(() => {
    const element = host.current;
    if (!element || !pixels) return;
    setZoom(Math.max(0.05, Math.min(1, (element.clientWidth - 48) / pixels.width, (element.clientHeight - 48) / pixels.height)));
  }, [pixels]);

  useEffect(() => {
    if (pid == null || !device) return;
    const controller = new AbortController();
    const url = `/api/download/${encodeURIComponent(device)}/${pid}?path=${encodeURIComponent(params.path)}`;
    void fetch(url, { signal: controller.signal })
      .then((response) => {
        if (!response.ok) throw new Error(`Unable to read texture (${response.status})`);
        return response.arrayBuffer();
      })
      .then((data) => decodeImage(data, name, controller.signal))
      .then((result) => {
        if (!result) throw new Error("Not a supported KTX texture");
        setPixels(result);
      })
      .catch((cause: unknown) => {
        if (!(cause instanceof DOMException && cause.name === "AbortError")) {
          setError(cause instanceof Error ? cause.message : String(cause));
        }
      });
    return () => controller.abort();
  }, [device, name, params.path, pid]);

  useEffect(() => {
    if (!pixels || !canvas.current) return;
    const target = canvas.current;
    target.width = pixels.width;
    target.height = pixels.height;
    const context = target.getContext("2d");
    if (!context) return;
    context.putImageData(
      new ImageData(new Uint8ClampedArray(pixels.rgba.buffer), pixels.width, pixels.height),
      0,
      0,
    );
    requestAnimationFrame(fit);
  }, [fit, pixels]);

  if (pid == null || !device) {
    return <div className="flex h-full items-center justify-center text-muted-foreground">No session available</div>;
  }

  return (
    <div className="relative h-full bg-background">
      <div
        ref={host}
        className="absolute inset-0 overflow-auto"
        onWheel={(event) => {
          if (!event.ctrlKey || !pixels) return;
          event.preventDefault();
          setZoom((value) => Math.min(8, Math.max(0.05, value * (event.deltaY < 0 ? 1.1 : 0.9))));
        }}
      >
        {error ? (
          <div role="alert" className="flex h-full items-center justify-center p-6 text-destructive">{error}</div>
        ) : pixels ? (
          <div className="flex min-h-full min-w-full items-center justify-center p-6">
            <canvas
              ref={canvas}
              role="img"
              aria-label={`${name}, decoded ${pixels.container} texture`}
              className="shrink-0 bg-[linear-gradient(45deg,var(--muted)_25%,transparent_25%),linear-gradient(-45deg,var(--muted)_25%,transparent_25%),linear-gradient(45deg,transparent_75%,var(--muted)_75%),linear-gradient(-45deg,transparent_75%,var(--muted)_75%)] bg-[length:16px_16px] bg-[position:0_0,0_8px,8px_-8px,-8px_0] shadow"
              style={{ width: pixels.width * zoom, height: pixels.height * zoom }}
            />
          </div>
        ) : (
          <div className="flex h-full items-center justify-center text-muted-foreground">Decoding texture</div>
        )}
      </div>
      {pixels && (
        <>
          <div className="pointer-events-none absolute left-3 top-3 flex gap-2 rounded-md border bg-background/90 px-2 py-1 text-xs text-muted-foreground shadow-sm backdrop-blur">
            <span>{pixels.container}</span>
            <span>{pixels.compression}</span>
            {pixels.tiled && <span>Tiled</span>}
            <span>{pixels.width} × {pixels.height}</span>
          </div>
          <div className="absolute bottom-3 right-3 flex items-center rounded-md border bg-background/90 p-1 shadow-sm backdrop-blur">
            <Button variant="ghost" size="icon-sm" aria-label="Zoom out" onClick={() => setZoom((value) => Math.max(0.05, value / 1.2))}>
              <Minus />
            </Button>
            <button className="min-w-14 px-1 text-xs tabular-nums" onClick={() => setZoom(1)}>{Math.round(zoom * 100)}%</button>
            <Button variant="ghost" size="icon-sm" aria-label="Zoom in" onClick={() => setZoom((value) => Math.min(8, value * 1.2))}>
              <Plus />
            </Button>
            <Button variant="ghost" size="icon-sm" aria-label="Fit texture" onClick={fit}>
              <Scan />
            </Button>
          </div>
        </>
      )}
    </div>
  );
}
