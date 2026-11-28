import { useEffect, useRef, useState } from "react";
import type { IDockviewPanelProps } from "dockview";
import { useSession } from "@/context/SessionContext";
import { ZoomIn, ZoomOut } from "lucide-react";
import { Button } from "@/components/ui/button";
import { decodeImage } from "@/lib/image-preview";
import type { Pixels } from "@/lib/apple-image";

export interface ImagePreviewTabParams {
  path: string;
}

export function ImagePreviewTab({ params }: IDockviewPanelProps<ImagePreviewTabParams>) {
  const { pid, device } = useSession();
  const [zoom, setZoom] = useState(100);
  const [loadError, setLoadError] = useState(false);
  const [fallback, setFallback] = useState(false);
  const [pixels, setPixels] = useState<Pixels | null>(null);
  const canvas = useRef<HTMLCanvasElement>(null);

  const fullPath = params?.path || "";
  const name = fullPath.split("/").at(-1) || "Image";

  useEffect(() => {
    if (!fallback || !pid || !device) return;
    const controller = new AbortController();
    const url = `/api/download/${device}/${pid}?path=${encodeURIComponent(fullPath)}`;
    fetch(url, { signal: controller.signal })
      .then((response) => {
        if (!response.ok) throw new Error(`Unable to load image (${response.status})`);
        return response.arrayBuffer();
      })
      .then((data) => decodeImage(data, name, controller.signal))
      .then((result) => {
        if (!result) throw new Error("Browser could not decode this image");
        setPixels(result);
      })
      .catch((error: unknown) => {
        if (!(error instanceof DOMException && error.name === "AbortError")) setLoadError(true);
      });
    return () => controller.abort();
  }, [device, fallback, fullPath, name, pid]);

  useEffect(() => {
    if (!pixels || !canvas.current) return;
    const target = canvas.current;
    target.width = pixels.width;
    target.height = pixels.height;
    target.getContext("2d")?.putImageData(
      new ImageData(new Uint8ClampedArray(pixels.rgba.buffer), pixels.width, pixels.height),
      0,
      0,
    );
  }, [pixels]);

  if (!pid || !device) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground">
        No session available
      </div>
    );
  }

  const imageUrl = `/api/download/${device}/${pid}?path=${encodeURIComponent(fullPath)}`;

  return (
    <div className="flex flex-col h-full">
      <div className="flex-none bg-muted/50 border-b px-4 py-2 flex items-center justify-between">
        <div className="ml-auto flex items-center gap-2">
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8"
            onClick={() => setZoom((z) => Math.max(25, z - 10))}
            disabled={zoom <= 25}
          >
            <ZoomOut className="h-4 w-4" />
          </Button>
          <input
            type="range"
            min="25"
            max="200"
            value={zoom}
            onChange={(e) => setZoom(Number(e.target.value))}
            className="w-32 h-2 bg-input rounded-lg appearance-none cursor-pointer accent-primary"
          />
          <span className="text-sm w-12 text-right">{zoom}%</span>
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8"
            onClick={() => setZoom((z) => Math.min(200, z + 10))}
            disabled={zoom >= 200}
          >
            <ZoomIn className="h-4 w-4" />
          </Button>
        </div>
      </div>
      <div className="flex-1 overflow-auto p-4 bg-background">
        <div className="flex items-center justify-center min-h-full">
          {loadError ? (
            <div className="text-foreground text-center">
              <div className="text-4xl mb-2">🖼️</div>
              <div>Failed to load image</div>
            </div>
          ) : pixels ? (
            <canvas
              ref={canvas}
              style={{ transform: `scale(${zoom / 100})` }}
              className="max-w-none transition-transform duration-75"
            />
          ) : fallback ? (
            <div className="text-muted-foreground">Decoding image</div>
          ) : (
            <img
              src={imageUrl}
              alt={name}
              style={{ transform: `scale(${zoom / 100})` }}
              className="max-w-none transition-transform duration-75"
              onError={() => {
                if (/\.png$/i.test(name)) setFallback(true);
                else setLoadError(true);
              }}
            />
          )}
        </div>
      </div>
    </div>
  );
}
