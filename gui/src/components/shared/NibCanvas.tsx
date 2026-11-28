import { useEffect, useMemo, useRef, useState } from 'react';
import { Scan, ShieldAlert, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import type { Color, Scene, View } from '@/lib/nib';

type Appearance = 'light' | 'dark';

const system: Record<string, [string, string]> = {
  blackColor: ['#000000', '#000000'],
  whiteColor: ['#ffffff', '#ffffff'],
  clearColor: ['transparent', 'transparent'],
  labelColor: ['#111827', '#f4f4f5'],
  secondaryLabelColor: ['#6b7280', '#a1a1aa'],
  tertiaryLabelColor: ['#9ca3af', '#71717a'],
  systemBackgroundColor: ['#ffffff', '#09090b'],
  secondarySystemBackgroundColor: ['#f3f4f6', '#18181b'],
  tertiarySystemBackgroundColor: ['#e5e7eb', '#27272a'],
  systemBlueColor: ['#007aff', '#0a84ff'],
  systemRedColor: ['#ff3b30', '#ff453a'],
  systemGreenColor: ['#34c759', '#30d158'],
  systemOrangeColor: ['#ff9500', '#ff9f0a'],
  systemYellowColor: ['#ffcc00', '#ffd60a'],
  separatorColor: ['#c6c6c8', '#38383a'],
};

function paint(color: Color | undefined, appearance: Appearance) {
  if (!color) return;
  if (color.system) return system[color.system]?.[appearance === 'dark' ? 1 : 0] ?? (appearance === 'dark' ? '#f4f4f5' : '#111827');
  const unit = (value: number) => Math.max(0, Math.min(255, Math.round(value * 255)));
  if (color.white !== undefined) return `rgba(${unit(color.white)}, ${unit(color.white)}, ${unit(color.white)}, ${color.alpha})`;
  if (color.red !== undefined && color.green !== undefined && color.blue !== undefined) return `rgba(${unit(color.red)}, ${unit(color.green)}, ${unit(color.blue)}, ${color.alpha})`;
}

function contents(view: View, appearance: Appearance) {
  const text = view.text ?? view.placeholder;
  if (view.type.includes('Switch')) return <div className={`absolute inset-0 m-auto h-[62%] w-[88%] rounded-full ${view.on ? 'bg-[#34c759]' : 'bg-zinc-300 dark:bg-zinc-700'}`}><span className={`absolute top-[6%] aspect-square h-[88%] rounded-full bg-white shadow ${view.on ? 'right-[3%]' : 'left-[3%]'}`} /></div>;
  if (view.type.includes('Slider')) return <><span className="absolute left-[4%] right-[4%] top-1/2 h-1 -translate-y-1/2 rounded bg-zinc-300 dark:bg-zinc-700" /><span className="absolute top-1/2 size-5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-white shadow" style={{ left: `${4 + 92 * Math.max(0, Math.min(1, view.value ?? 0))}%` }} /></>;
  if (view.type.includes('ProgressView')) return <span className="absolute left-[2%] right-[2%] top-1/2 h-1 -translate-y-1/2 rounded bg-zinc-300 dark:bg-zinc-700" />;
  if (view.type.includes('ImageView')) return <div className="flex size-full items-center justify-center bg-zinc-200/50 text-[10px] text-zinc-500 dark:bg-zinc-800/60">Image</div>;
  if (view.type.includes('TableView') || view.type.includes('CollectionView')) return <div className="size-full bg-[repeating-linear-gradient(to_bottom,transparent_0,transparent_43px,rgba(128,128,128,.25)_44px)]" />;
  if (!text && !view.type.includes('Button') && !view.type.includes('TextField') && !view.type.includes('TextView')) return null;
  const align = view.alignment === 1 || view.type.includes('Button') ? 'center' : view.alignment === 2 ? 'right' : 'left';
  return <div className={`flex size-full items-center overflow-hidden px-1 ${view.type.includes('TextView') ? 'items-start py-1' : ''}`} style={{ color: paint(view.textColor, appearance), fontSize: view.fontSize, fontWeight: view.fontWeight === 2 ? 700 : undefined, textAlign: align, justifyContent: align === 'center' ? 'center' : align === 'right' ? 'flex-end' : 'flex-start' }}>
    <span className={view.type.includes('Label') ? 'whitespace-pre-wrap' : 'truncate'}>{text ?? (view.type.includes('Button') ? 'Button' : '')}</span>
  </div>;
}

function Node({ view, appearance, selected, select, root = false }: { view: View; appearance: Appearance; selected?: number; select(id: number): void; root?: boolean }) {
  const control = view.type.includes('Button');
  const input = view.type.includes('TextField') || view.type.includes('TextView');
  const style = {
    left: root ? 0 : view.frame.x,
    top: root ? 0 : view.frame.y,
    width: view.frame.width,
    height: view.frame.height,
    opacity: view.hidden ? 0.28 : view.alpha,
    color: paint(view.textColor, appearance),
    backgroundColor: paint(view.background, appearance) ?? (control ? appearance === 'dark' ? '#27272a' : '#e5e7eb' : input ? appearance === 'dark' ? '#18181b' : '#ffffff' : undefined),
  };
  return <div role="button" tabIndex={0} aria-label={`${view.className ?? view.type} object ${view.id}`} aria-pressed={selected === view.id} data-nib-view={view.id} className={`absolute overflow-hidden outline-none ${control || input ? 'rounded-md border border-black/20 dark:border-white/20' : ''} ${selected === view.id ? 'ring-2 ring-inset ring-amber-500' : view.codeBacked ? 'ring-1 ring-inset ring-violet-500/80' : 'hover:ring-1 hover:ring-inset hover:ring-sky-500/80'} focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-sky-500`} style={style} onClick={(event) => { event.stopPropagation(); select(view.id); }} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); event.stopPropagation(); select(view.id); } }}>
    {contents(view, appearance)}
    {view.children.map(child => <Node key={child.id} view={child} appearance={appearance} selected={selected} select={select} />)}
  </div>;
}

export function NibCanvas({ scene, appearance, fit, scale, onFit, onScale }: { scene: Scene; appearance: Appearance; fit: boolean; scale: number; onFit(value: boolean): void; onScale(value: number): void }) {
  const [selected, setSelected] = useState<number>();
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const host = useRef<HTMLDivElement>(null);
  const drag = useRef<{ id: number; x: number; y: number; pan: { x: number; y: number }; moved: boolean } | undefined>(undefined);
  const suppress = useRef(false);
  const live = useRef({ pan, scale });
  live.current = { pan, scale };
  const byId = useMemo(() => {
    const items = new Map<number, View>();
    const visit = (view: View) => { items.set(view.id, view); view.children.forEach(visit); };
    scene.roots.forEach(visit);
    return items;
  }, [scene]);
  const selectedView = selected === undefined ? undefined : byId.get(selected);
  useEffect(() => {
    const element = host.current;
    if (!element) return;
    const resize = () => {
      if (!fit) return;
      const width = Math.max(1, element.clientWidth - 64);
      const height = Math.max(1, element.clientHeight - 64);
      setPan({ x: 0, y: 0 });
      onScale(Math.max(0.05, Math.min(2, width / scene.width, height / scene.height)));
    };
    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(element);
    return () => observer.disconnect();
  }, [fit, onScale, scene.height, scene.width]);
  useEffect(() => {
    const element = host.current;
    if (!element) return;
    const wheel = (event: WheelEvent) => {
      event.preventDefault();
      event.stopPropagation();
      onFit(false);
      if (!event.ctrlKey && !event.metaKey) {
        setPan(value => ({ x: value.x - event.deltaX, y: value.y - event.deltaY }));
        return;
      }
      const rect = element.getBoundingClientRect();
      const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? element.clientHeight : 1;
      const delta = Math.max(-100, Math.min(100, event.deltaY * unit));
      const before = live.current;
      const next = Math.max(0.05, Math.min(4, before.scale * Math.exp(-delta * 0.01)));
      const point = { x: event.clientX - rect.left - rect.width / 2, y: event.clientY - rect.top - rect.height / 2 };
      const ratio = next / before.scale;
      setPan({ x: point.x - (point.x - before.pan.x) * ratio, y: point.y - (point.y - before.pan.y) * ratio });
      onScale(next);
    };
    element.addEventListener('wheel', wheel, { passive: false });
    return () => element.removeEventListener('wheel', wheel);
  }, [onFit, onScale]);
  const root = scene.roots[0];
  const select = (id: number) => { if (!suppress.current) setSelected(id); };
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex min-h-0 flex-1">
      <div ref={host} aria-label="Reconstructed interface; pinch to zoom and two-finger scroll or drag to pan" className="relative min-h-0 flex-1 touch-none overflow-hidden bg-[radial-gradient(circle,var(--border)_1px,transparent_1px)] bg-[size:16px_16px] cursor-grab active:cursor-grabbing"
        onPointerDown={event => { if (event.button !== 0) return; drag.current = { id: event.pointerId, x: event.clientX, y: event.clientY, pan: live.current.pan, moved: false }; }}
        onPointerMove={event => {
          const value = drag.current;
          if (!value || value.id !== event.pointerId) return;
          const dx = event.clientX - value.x;
          const dy = event.clientY - value.y;
          if (!value.moved && Math.abs(dx) + Math.abs(dy) < 4) return;
          value.moved = true;
          suppress.current = true;
          onFit(false);
          event.currentTarget.setPointerCapture(event.pointerId);
          setPan({ x: value.pan.x + dx, y: value.pan.y + dy });
        }}
        onPointerUp={event => {
          const moved = drag.current?.id === event.pointerId && drag.current.moved;
          drag.current = undefined;
          if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId);
          if (moved) setTimeout(() => { suppress.current = false; }, 0);
        }}
        onPointerCancel={() => { drag.current = undefined; suppress.current = false; }}
        onLostPointerCapture={() => { drag.current = undefined; }}>
        {root ? <div className="absolute left-1/2 top-1/2 origin-center overflow-hidden shadow-xl ring-1 ring-black/25" style={{ width: root.frame.width, height: root.frame.height, marginLeft: -root.frame.width / 2, marginTop: -root.frame.height / 2, transform: `translate(${pan.x}px, ${pan.y}px) scale(${scale})`, background: appearance === 'dark' ? '#09090b' : '#ffffff', color: appearance === 'dark' ? '#f4f4f5' : '#111827', colorScheme: appearance }} onClick={() => select(root.id)}><Node view={root} root appearance={appearance} selected={selected} select={select} /></div> : <p className="p-6 text-sm text-muted-foreground">No reconstructable views</p>}
        <div className="absolute bottom-2 right-2 z-10 flex items-center gap-0.5 rounded border bg-background/90 p-0.5 shadow-sm backdrop-blur" onPointerDown={event => event.stopPropagation()}>
          <Button variant="ghost" size="xs" aria-label="Fit preview" aria-pressed={fit} onClick={() => onFit(true)}><Scan />Fit</Button>
          <Button variant="ghost" size="xs" aria-label="Actual size" aria-pressed={!fit && scale === 1} onClick={() => { onFit(false); onScale(1); setPan({ x: 0, y: 0 }); }}>100%</Button>
        </div>
      </div>
      {selectedView && <aside aria-label="Selected view" className="w-64 shrink-0 overflow-auto border-l bg-background"><div className="flex items-start gap-2 border-b p-3"><div className="min-w-0 flex-1"><h3 className="truncate text-sm font-medium">{selectedView.className ?? selectedView.type}</h3><p className="font-mono text-[11px] text-muted-foreground">Object #{selectedView.id}</p></div><Button variant="ghost" size="icon-xs" aria-label="Dismiss selection" onClick={() => setSelected(undefined)}><X /></Button></div>{selectedView.codeBacked && <div className="m-3 flex gap-2 rounded border border-violet-500/40 bg-violet-500/10 p-2 text-xs text-violet-700 dark:text-violet-300"><ShieldAlert className="mt-0.5 size-3.5 shrink-0" /><p>Runtime-backed class. The preview does not instantiate it or run initializers, setters, outlet code, or awakeFromNib.</p></div>}<dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-2 p-3 text-xs">{selectedView.className && <><dt className="text-muted-foreground">Runtime class</dt><dd className="break-all font-mono">{selectedView.className}</dd><dt className="text-muted-foreground">UIKit base</dt><dd className="font-mono">{selectedView.type}</dd></>}<dt className="text-muted-foreground">Frame</dt><dd className="font-mono">{Math.round(selectedView.frame.x)}, {Math.round(selectedView.frame.y)}, {Math.round(selectedView.frame.width)} × {Math.round(selectedView.frame.height)}</dd>{selectedView.text !== undefined && <><dt className="text-muted-foreground">Text</dt><dd className="break-words">{selectedView.text}</dd></>}<dt className="text-muted-foreground">Subviews</dt><dd>{selectedView.children.length}</dd></dl></aside>}
    </div>
    {scene.issues.length > 0 && <div role="status" className="max-h-20 shrink-0 overflow-auto border-t px-3 py-2 text-xs text-amber-600 dark:text-amber-400">{scene.issues.map(issue => <p key={issue}>{issue}</p>)}</div>}
  </div>;
}
