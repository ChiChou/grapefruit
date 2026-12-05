import { useEffect, useMemo, useRef, useState } from 'react';
import { Minus, Plus, Scan, Focus } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useList } from '@/lib/use-list';
import { color, bytes } from '@/lib/regions';
import { layout, minimum, gapHeight, type Band, type Entry } from '@/lib/address-stack';

export type { Band } from '@/lib/address-stack';
export interface RangeOverlay { id: string; name: string; start: string; size: number }
export interface SectionOverlay { id?: string; name: string; segment?: string; start: string; size: number; protection: string }

const hex = (n: bigint) => `0x${n.toString(16)}`;
const left = 152, right = 12;
const label = (value: string, width: number) => {
  const count = Math.max(0, Math.floor((width - 12) / 6.2));
  return value.length > count ? `${value.slice(0, Math.max(0, count - 1))}…` : value;
};
function portion(startValue: string, size: number, entry: Entry) {
  const value = BigInt(startValue), limit = value + BigInt(size);
  const start = value < entry.start ? entry.start : value;
  const end = limit > entry.end ? entry.end : limit;
  const span = entry.end - entry.start || 1n;
  return {
    top: entry.top + Number((start - entry.start) * 1_000_000n / span) / 1_000_000 * entry.height,
    height: Math.max(1, Number((end - start) * 1_000_000n / span) / 1_000_000 * entry.height),
  };
}

export function AddressStack({ items, selected, select, points = [], overlays = [], selectedOverlay, selectOverlay, sections = [], selectSection }: { items: Band[]; selected?: string; select(id: string): void; points?: { name: string; address: string }[]; overlays?: RangeOverlay[]; selectedOverlay?: string; selectOverlay?: (id: string) => void; sections?: SectionOverlay[]; selectSection?: (id: string) => void }) {
  const [zoom, setZoom] = useState(1), [height, setHeight] = useState(400), [width, setWidth] = useState(0);
  const [mapSize, setMapSize] = useState(520), [moduleSize, setModuleSize] = useState(320), [sectionSize, setSectionSize] = useState(420);
  const host = useRef<HTMLDivElement>(null);
  const anchor = useRef<{ id: string; fraction: number } | null>(null);
  const drag = useRef<{ pointer: number; edge: 'mapping' | 'module' | 'section' } | null>(null);
  const model = useMemo(() => layout(items, height, zoom), [items, height, zoom]);
  const ranges = useMemo(() => model.entries.filter((entry) => entry.item), [model]);
  const active = model.entries.find((entry) => entry.item?.id === selected);
  const mapWidth = Math.max(360, Math.min(900, mapSize));
  const moduleWidth = overlays.length ? Math.max(180, Math.min(640, moduleSize)) : 0;
  const sectionWidth = Math.max(280, Math.min(800, sectionSize));
  const card = mapWidth + moduleWidth;
  const detailWidth = sections.length ? sectionWidth : 0;
  const canvasWidth = left + card + detailWidth + right;
  const moduleX = left + mapWidth, detailX = moduleX + moduleWidth;
  const keys = useList(host, {
    count: ranges.length,
    scroll: (index) => {
      const entry = ranges[index];
      if (entry && host.current) host.current.scrollTop = entry.top;
    },
  });
  useEffect(() => {
    const element = host.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry.contentRect.height > 0) setHeight(entry.contentRect.height);
      if (entry.contentRect.width > 0) setWidth(entry.contentRect.width);
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    const saved = anchor.current;
    if (!saved || !host.current) return;
    const entry = model.entries.find((entry) => entry.id === saved.id);
    if (entry) host.current.scrollTop = entry.top + saved.fraction * entry.height - height / 2;
    anchor.current = null;
  }, [model, height]);
  useEffect(() => {
    if (overlays.length && detailWidth && host.current) host.current.scrollTo({ left: Math.max(0, canvasWidth - width), behavior: 'smooth' });
  }, [selectedOverlay, detailWidth, canvasWidth, width, overlays.length]);
  const changeZoom = (value: number, selection = false) => {
    const middle = (host.current?.scrollTop ?? 0) + height / 2;
    const entry = selection ? active : model.entries.find((entry) => entry.top <= middle && entry.top + entry.height > middle);
    if (entry) anchor.current = { id: entry.id, fraction: selection ? 0.5 : (middle - entry.top) / entry.height };
    setZoom(Math.max(0, Math.min(128, value)));
    if (value === zoom && selection && active && host.current) host.current.scrollTop = active.top + active.height / 2 - height / 2;
  };
  const live = useRef({ zoom, changeZoom });
  live.current = { zoom, changeZoom };
  useEffect(() => {
    const element = host.current;
    if (!element) return;
    const wheel = (event: WheelEvent) => {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      live.current.changeZoom(Math.max(0.125, live.current.zoom) * (event.deltaY < 0 ? 1.25 : 0.8));
    };
    element.addEventListener('wheel', wheel, { passive: false });
    return () => element.removeEventListener('wheel', wheel);
  }, []);
  const origin = () => {
    const element = host.current;
    if (!element) return;
    const rect = element.getBoundingClientRect();
    return rect.left + left - element.scrollLeft;
  };
  const resizeMap = (clientX: number) => { const start = origin(); if (start !== undefined) setMapSize(Math.max(360, Math.min(900, clientX - start))); };
  const resizeModule = (clientX: number) => { const start = origin(); if (start !== undefined) setModuleSize(Math.max(180, Math.min(640, clientX - start - mapWidth))); };
  const resizeSection = (clientX: number) => { const start = origin(); if (start !== undefined) setSectionSize(Math.max(280, Math.min(800, clientX - start - mapWidth - moduleWidth))); };
  return <div className="flex h-full min-h-0 flex-col" aria-label="Address stack">
    <div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto">
      {!model.entries.length ? <p className="p-3 text-xs text-muted-foreground">No ranges</p> : <svg role="group" aria-label="Interactive address layout" width={canvasWidth} height={model.height} viewBox={`0 0 ${canvasWidth} ${model.height}`} className="block max-w-none text-foreground">
        {model.entries.map((entry) => {
          const item = entry.item;
          if (!item) return <g key={entry.id} aria-label={`Address gap ${hex(entry.start)} to ${hex(entry.end)}`}>
            <text x={12} y={entry.top + entry.height / 2 + 4} className="fill-muted-foreground font-mono text-[10px]">{hex(entry.start)}</text>
            <line x1={left} x2={left + card} y1={entry.top + entry.height / 2} y2={entry.top + entry.height / 2} className="stroke-border" strokeDasharray="4 4" />
            <text x={left + card - 4} y={entry.top + entry.height / 2 - 5} textAnchor="end" className="fill-muted-foreground text-[10px]">{bytes(entry.end - entry.start)} gap</text>
          </g>;
          const marks = points.filter((point) => { const address = BigInt(point.address); return address >= entry.start && address < entry.end; }).slice(0, 200);
          const images = overlays.filter((range) => { const start = BigInt(range.start), end = start + BigInt(range.size); return start < entry.end && end > entry.start; }).slice(0, 1000);
          const parts = sections.filter((section) => { const start = BigInt(section.start), end = start + BigInt(section.size); return start < entry.end && end > entry.start; }).slice(0, 1000);
          const y = entry.top + 1, h = Math.max(1, entry.height - 2);
          return <g key={item.id}>
            <text x={12} y={entry.top + 14} className="fill-muted-foreground font-mono text-[10px]">{hex(entry.start)}</text>
            {entry.height > 70 && <text x={12} y={entry.top + entry.height - 10} className="fill-muted-foreground font-mono text-[10px]">{hex(entry.end)}</text>}
            <g role="button" data-nav-index={entry.index} tabIndex={0} aria-label={`Range ${item.name}`} aria-pressed={selected === item.id} onClick={() => select(item.id)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); select(item.id); } }} className="cursor-pointer outline-none">
              <title>{`${item.name}\n${hex(entry.start)} to ${hex(entry.end)}\n${bytes(item.size)}\n${item.protection}${entry.overlap ? '\nOverlaps another range' : ''}`}</title>
              <rect x={left} y={y} width={card} height={h} rx={3} fill={`color-mix(in srgb, ${color(item.protection)} 12%, var(--background))`} stroke={selected === item.id ? 'currentColor' : 'var(--border)'} />
              <rect x={left} y={y} width={3} height={h} rx={2} fill={color(item.protection)} />
              {entry.height >= 24 && <text x={left + 12} y={entry.top + 27} className="fill-foreground font-mono text-xs">{label(item.name, card - moduleWidth - 120)}</text>}
              {entry.overlap && entry.height >= 24 && <text x={moduleX - 112} y={entry.top + 27} className="fill-muted-foreground text-[10px]">Overlap</text>}
              {entry.height >= 24 && <><text x={moduleX - 54} y={entry.top + 27} textAnchor="end" className="fill-muted-foreground text-[11px]">{bytes(item.size)}</text><text x={moduleX - 12} y={entry.top + 27} textAnchor="end" className="fill-muted-foreground font-mono text-[10px]">{item.protection}</text></>}
            </g>
            <line x1={moduleX} x2={moduleX} y1={y} y2={y + h} className="stroke-border" />
            {images.map((range) => {
              const box = portion(range.start, range.size, entry), current = selectedOverlay === range.id;
              return <g key={range.id} role="button" tabIndex={0} aria-label={`Inspect ${range.name} sections`} aria-pressed={current} onClick={(event) => { event.stopPropagation(); selectOverlay?.(range.id); }} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); selectOverlay?.(range.id); } }} className="cursor-pointer outline-none">
                <title>{`${range.name}\n${range.start}\n${bytes(range.size)}`}</title>
                <rect x={moduleX} y={box.top} width={moduleWidth} height={box.height} fill={current ? 'color-mix(in srgb, #38bdf8 60%, var(--background))' : 'color-mix(in srgb, #38bdf8 30%, var(--background))'} stroke={current ? 'white' : '#38bdf8'} />
                {box.height >= 12 && <text x={moduleX + 6} y={box.top + 10} className="pointer-events-none fill-sky-100 text-[9px]">{label(range.name, moduleWidth)}</text>}
              </g>;
            })}
            {detailWidth > 0 && <>
              <rect x={detailX} y={y} width={detailWidth} height={h} rx={3} fill="var(--background)" stroke="var(--border)" />
              {parts.map((section) => {
                const box = portion(section.start, section.size, entry), name = section.segment ? `${section.segment}.${section.name}` : section.name;
                return <g key={`${section.name}:${section.start}`} role={selectSection ? "button" : undefined} tabIndex={selectSection ? 0 : undefined} onClick={() => section.id && selectSection?.(section.id)} onKeyDown={(event) => { if (section.id && selectSection && (event.key === "Enter" || event.key === " ")) { event.preventDefault(); selectSection(section.id); } }} aria-label={`${name} ${section.start} to ${hex(BigInt(section.start) + BigInt(section.size))} ${bytes(section.size)} ${section.protection}`}>
                  <title>{`${name}\n${section.start} to ${hex(BigInt(section.start) + BigInt(section.size))}\n${bytes(section.size)}\n${section.protection}`}</title>
                  <rect x={detailX} y={box.top} width={detailWidth} height={box.height} fill={`color-mix(in srgb, ${color(section.protection)} 75%, var(--background))`} stroke={section.id === selected ? "var(--foreground)" : color(section.protection)} strokeWidth={section.id === selected ? 2 : 1} />
                  {box.height >= 12 && <text x={detailX + 6} y={box.top + 10} className="pointer-events-none fill-white text-[9px]">{label(name, detailWidth)}</text>}
                </g>;
              })}
            </>}
            {marks.map((point, index) => {
              const top = entry.top + Number((BigInt(point.address) - entry.start) * 1_000_000n / (entry.end - entry.start || 1n)) / 1_000_000 * entry.height;
              return <line key={index} x1={left} x2={left + card} y1={top} y2={top} className="stroke-foreground/30"><title>{`${point.name} (${point.address})`}</title></line>;
            })}
          </g>;
        })}
        {!!overlays.length && <g>
          <line x1={moduleX} x2={moduleX} y1={0} y2={model.height} className="pointer-events-none stroke-border" />
          <rect
            role="separator"
            aria-label="Resize mapping column"
            aria-orientation="vertical"
            aria-valuemin={360}
            aria-valuemax={900}
            aria-valuenow={Math.round(mapWidth)}
            tabIndex={0}
            x={moduleX - 5}
            y={0}
            width={10}
            height={model.height}
            fill="transparent"
            className="cursor-col-resize outline-none"
            onDoubleClick={() => setMapSize(520)}
            onPointerDown={(event) => {
              if (event.button !== 0) return;
              event.preventDefault();
              event.currentTarget.setPointerCapture(event.pointerId);
              drag.current = { pointer: event.pointerId, edge: 'mapping' };
              resizeMap(event.clientX);
            }}
            onPointerMove={(event) => { if (drag.current?.pointer === event.pointerId && drag.current.edge === 'mapping') resizeMap(event.clientX); }}
            onPointerUp={(event) => { if (drag.current?.pointer === event.pointerId) drag.current = null; }}
            onPointerCancel={(event) => { if (drag.current?.pointer === event.pointerId) drag.current = null; }}
            onKeyDown={(event) => {
              if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
              event.preventDefault();
              setMapSize((value) => Math.max(360, Math.min(900, value + (event.key === 'ArrowLeft' ? -20 : 20))));
            }}
          ><title>Drag to resize the mapping column. Double-click to reset.</title></rect>
          <line x1={detailX} x2={detailX} y1={0} y2={model.height} className="pointer-events-none stroke-border" />
          <rect
            role="separator"
            aria-label="Resize loaded dylib column"
            aria-orientation="vertical"
            aria-valuemin={180}
            aria-valuemax={640}
            aria-valuenow={Math.round(moduleWidth)}
            tabIndex={0}
            x={detailX - 5}
            y={0}
            width={10}
            height={model.height}
            fill="transparent"
            className="cursor-col-resize outline-none"
            onDoubleClick={() => setModuleSize(320)}
            onPointerDown={(event) => {
              if (event.button !== 0) return;
              event.preventDefault();
              event.currentTarget.setPointerCapture(event.pointerId);
              drag.current = { pointer: event.pointerId, edge: 'module' };
              resizeModule(event.clientX);
            }}
            onPointerMove={(event) => { if (drag.current?.pointer === event.pointerId && drag.current.edge === 'module') resizeModule(event.clientX); }}
            onPointerUp={(event) => { if (drag.current?.pointer === event.pointerId) drag.current = null; }}
            onPointerCancel={(event) => { if (drag.current?.pointer === event.pointerId) drag.current = null; }}
            onKeyDown={(event) => {
              if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
              event.preventDefault();
              setModuleSize((value) => Math.max(180, Math.min(640, value + (event.key === 'ArrowLeft' ? -20 : 20))));
            }}
          ><title>Drag to resize the loaded dylib column. Double-click to reset.</title></rect>
          {detailWidth > 0 && <>
            <line x1={detailX + detailWidth} x2={detailX + detailWidth} y1={0} y2={model.height} className="pointer-events-none stroke-border" />
            <rect
              role="separator"
              aria-label="Resize section column"
              aria-orientation="vertical"
              aria-valuemin={280}
              aria-valuemax={800}
              aria-valuenow={Math.round(sectionWidth)}
              tabIndex={0}
              x={detailX + detailWidth - 5}
              y={0}
              width={10}
              height={model.height}
              fill="transparent"
              className="cursor-col-resize outline-none"
              onDoubleClick={() => setSectionSize(420)}
              onPointerDown={(event) => {
                if (event.button !== 0) return;
                event.preventDefault();
                event.currentTarget.setPointerCapture(event.pointerId);
                drag.current = { pointer: event.pointerId, edge: 'section' };
                resizeSection(event.clientX);
              }}
              onPointerMove={(event) => { if (drag.current?.pointer === event.pointerId && drag.current.edge === 'section') resizeSection(event.clientX); }}
              onPointerUp={(event) => { if (drag.current?.pointer === event.pointerId) drag.current = null; }}
              onPointerCancel={(event) => { if (drag.current?.pointer === event.pointerId) drag.current = null; }}
              onKeyDown={(event) => {
                if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
                event.preventDefault();
                setSectionSize((value) => Math.max(280, Math.min(800, value + (event.key === 'ArrowLeft' ? -20 : 20))));
              }}
            ><title>Drag to resize the section column. Double-click to reset.</title></rect>
          </>}
        </g>}
      </svg>}
    </div>
    <div className="flex min-h-9 shrink-0 flex-wrap items-center gap-1 border-t px-2 py-1 text-xs">
      <Button size="icon-xs" variant="ghost" aria-label="Zoom address stack out" onClick={() => changeZoom(zoom / 2)}><Minus /></Button>
      <Button size="xs" variant="ghost" aria-label="Reset address zoom to 100%" onClick={() => changeZoom(1)}>{Math.round(zoom * 100)}%</Button>
      <Button size="icon-xs" variant="ghost" aria-label="Zoom address stack in" onClick={() => changeZoom(Math.max(0.125, zoom) * 2)}><Plus /></Button>
      <Button size="xs" variant="ghost" onClick={() => { anchor.current = null; setZoom(Math.max(0, (height - ranges.length * minimum - (model.entries.length - ranges.length) * gapHeight) / height)); host.current?.scrollTo({ top: 0 }); }}><Scan />Fit</Button>
      <Button size="xs" variant="ghost" disabled={!active} onClick={() => {
        if (!active) return;
        const ratio = model.total ? Number(BigInt(active.item!.size) * 1_000_000n / model.total) / 1_000_000 : 0;
        changeZoom(ratio ? (height * 0.7 - minimum) / (ratio * height) : zoom, true);
      }}><Focus />Selection</Button>
      <span className="ml-auto text-[11px] text-muted-foreground" title="Ranges are ordered by address. Gaps are condensed; small ranges have a minimum height so their labels remain readable.">{ranges.length} ranges</span>
    </div>
  </div>;
}
