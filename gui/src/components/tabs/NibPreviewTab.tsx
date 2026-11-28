import { useMemo, useState } from 'react';
import type { IDockviewPanelProps } from 'dockview';
import { Moon, ShieldAlert, Sun } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { ArchiveView } from '@/components/shared/ArchiveView';
import { ArchiveBehaviors, type BehaviorSource } from '@/components/shared/ArchiveBehaviors';
import { NibCanvas } from '@/components/shared/NibCanvas';
import { PlistView } from '@/components/shared/UnifiedPlistViewer';
import type { PlistValue } from '@/components/shared/PlistTreeView';
import { Loading } from '@/components/shared/Loading';
import { useSession } from '@/context/SessionContext';
import { useDock } from '@/context/DockContext';
import { useFruityQuery } from '@/lib/queries';
import { detects, inspect, links, maxSize, scene } from '@/lib/nib';

export function NibPreviewTab({ params }: IDockviewPanelProps<{ path: string }>) {
  const { path } = params;
  const { device, pid } = useSession();
  const { openFilePanel } = useDock();
  const name = path.split('/').at(-1) ?? 'NIB';
  const url = (value: string) => `/api/download/${encodeURIComponent(device!)}/${pid}?path=${encodeURIComponent(value)}`;
  const [view, setView] = useState<'preview' | 'objects'>('preview');
  const [appearance, setAppearance] = useState<'light' | 'dark'>('light');
  const [fit, setFit] = useState(true);
  const [scale, setScale] = useState(1);
  const query = useFruityQuery(['nib', path], async api => {
    const read = async (value: string) => {
      const size = await api.fs.size(value);
      if (!Number.isSafeInteger(size) || size <= 0 || size > maxSize) throw new Error('NIB inspection requires a file between 1 byte and 16 MiB. Use Hex for larger files.');
      const response = await fetch(url(value), { headers: { Range: `bytes=0-${size - 1}` } });
      if (response.status !== 206 || response.headers.get('Content-Range') !== `bytes 0-${size - 1}/${size}`) {
        await response.body?.cancel();
        throw new Error(`Invalid NIB file response: HTTP ${response.status}`);
      }
      const bytes = new Uint8Array(await response.arrayBuffer());
      if (bytes.length !== size) throw new Error('Incomplete NIB file response');
      return bytes;
    };
    const bytes = await read(path);
    if (detects(bytes)) {
      const archive = inspect(bytes);
      if (scene(archive).roots.length) return { archive, preview: archive };
      const base = path.slice(0, path.lastIndexOf('/') + 1);
      for (const name of links(archive)) {
        try {
          const linked = inspect(await read(`${base}${name}`));
          if (scene(linked).roots.length) return { archive, preview: linked };
        } catch { /* Linked storyboard resources are optional. */ }
      }
      return { archive };
    }
    const prefix = new TextDecoder().decode(bytes.subarray(0, 128)).trimStart();
    if (prefix.startsWith('bplist') || prefix.startsWith('<?xml') || prefix.startsWith('<plist')) return { plist: await api.fs.plist(path) };
    throw new Error('Unrecognized NIB format. Expected NIBArchive or a property-list archive.');
  }, { retry: false });
  const preview = useMemo(() => query.data?.preview ? scene(query.data.preview) : undefined, [query.data?.preview]);
  const sources = useMemo((): BehaviorSource[] => {
    if (!query.data?.archive) return [];
    const values = [{ archive: query.data.archive, label: name }];
    if (query.data.preview && query.data.preview !== query.data.archive) values.push({ archive: query.data.preview, label: 'Linked view NIB' });
    return values;
  }, [name, query.data]);
  const display = view === 'preview' && preview?.roots.length ? 'preview' : 'objects';
  const codeBacked = useMemo(() => {
    if (!preview) return 0;
    let count = 0;
    const visit = (item: (typeof preview.roots)[number]) => {
      if (item.codeBacked) count++;
      item.children.forEach(visit);
    };
    preview.roots.forEach(visit);
    return count;
  }, [preview]);
  const modes = query.data?.archive && <><Button size="xs" variant={display === 'preview' ? 'secondary' : 'ghost'} aria-pressed={display === 'preview'} disabled={!preview?.roots.length} onClick={() => setView('preview')}>Preview</Button><Button size="xs" variant={display === 'objects' ? 'secondary' : 'ghost'} aria-pressed={display === 'objects'} onClick={() => setView('objects')}>Objects</Button></>;
  const actions = <><ArchiveBehaviors sources={sources} /><Button size="xs" variant="ghost" onClick={() => openFilePanel({ id: `hexPreview-${path}`, component: 'hexPreview', title: name, params: { path } })}>Hex</Button></>;
  const objects = display === 'objects' && !!query.data?.archive;
  return <div className="flex h-full min-h-0 flex-col">
    {!objects && <div className="flex min-h-9 shrink-0 items-center gap-1 overflow-x-auto border-b px-2 text-xs">
      {modes}
      {display === 'preview' && preview && <><span className="mx-1 h-4 w-px shrink-0 bg-border" /><span className="shrink-0 text-muted-foreground">{preview.count} views / {Math.round(preview.width)} × {Math.round(preview.height)}</span>{codeBacked > 0 && <span role="status" className="flex shrink-0 items-center gap-1 text-violet-600 dark:text-violet-400" title="Runtime classes are shown statically and are never instantiated"><ShieldAlert className="size-3.5" />{codeBacked} code-backed</span>}</>}
      <span className="flex-1" />
      {display === 'preview' && preview && <Button variant="ghost" size="icon-xs" aria-label={`Switch to ${appearance === 'light' ? 'dark' : 'light'} appearance`} title={`Switch to ${appearance === 'light' ? 'dark' : 'light'} appearance`} aria-pressed={appearance === 'dark'} onClick={() => setAppearance(value => value === 'light' ? 'dark' : 'light')}>{appearance === 'light' ? <Sun /> : <Moon />}</Button>}
      {actions}
    </div>}
    {query.isPending ? <Loading /> : query.error ? <div role="alert" className="p-3 text-sm text-destructive"><p>{query.error.message}</p><Button size="xs" variant="ghost" onClick={() => void query.refetch()}>Retry</Button></div> :
      query.data?.archive ? <div className="min-h-0 flex-1">{display === 'preview' && preview ? <NibCanvas scene={preview} appearance={appearance} fit={fit} scale={scale} onFit={setFit} onScale={setScale} /> : <ArchiveView archive={query.data.archive} showBehaviors={false} header={modes} actions={actions} />}</div> :
      query.data?.plist ? <PlistView requireArchive xml={query.data.plist.xml} value={query.data.plist.value as PlistValue} filename={name} /> : null}
  </div>;
}
