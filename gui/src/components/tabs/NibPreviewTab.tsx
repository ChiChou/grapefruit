import { useMemo, useState } from 'react';
import type { IDockviewPanelProps } from 'dockview';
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
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1 text-xs">
      <span className="min-w-0 flex-1 truncate font-mono" title={path}>{path}</span>
      {query.data?.archive && <><Button size="xs" variant={display === 'preview' ? 'secondary' : 'ghost'} aria-pressed={display === 'preview'} disabled={!preview?.roots.length} onClick={() => setView('preview')}>Preview</Button><Button size="xs" variant={display === 'objects' ? 'secondary' : 'ghost'} aria-pressed={display === 'objects'} onClick={() => setView('objects')}>Objects</Button></>}
      <ArchiveBehaviors sources={sources} />
      <Button size="xs" variant="ghost" onClick={() => openFilePanel({ id: `hexPreview-${path}`, component: 'hexPreview', title: name, params: { path } })}>Hex</Button>
      <Button size="xs" variant="ghost" nativeButton={false} render={<a href={url(path)} download={name} />}>Download</Button>
    </div>
    {query.isPending ? <Loading /> : query.error ? <div role="alert" className="p-3 text-sm text-destructive"><p>{query.error.message}</p><Button size="xs" variant="ghost" onClick={() => void query.refetch()}>Retry</Button></div> :
      query.data?.archive ? <div className="min-h-0 flex-1">{display === 'preview' && preview ? <NibCanvas scene={preview} /> : <ArchiveView archive={query.data.archive} showBehaviors={false} />}</div> :
      query.data?.plist ? <PlistView requireArchive xml={query.data.plist.xml} value={query.data.plist.value as PlistValue} filename={name} /> : null}
  </div>;
}
