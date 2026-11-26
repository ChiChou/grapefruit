import type { LinkCapture } from '@agent/common/symbol';

export type Mode = 'declared' | 'resolved' | 'all';
export interface Image {
  key: string;
  name: string;
  path?: string;
  from?: string;
  imports: LinkCapture['imports'];
  declarations: string[];
}
export interface Row extends Image {
  id: string;
  parent?: string;
  depth: number;
  cycle: boolean;
}

export function children(capture: LinkCapture, mode: Mode): Image[] {
  const images = new Map<string, Image>();
  const add = (key: string, name: string, path?: string) => {
    let image = images.get(key);
    if (!image) {
      image = { key, name: name.split('/').at(-1)!, path, from: capture.path, imports: [], declarations: [] };
      images.set(key, image);
    }
    return image;
  };
  if (mode !== 'resolved') for (const dep of capture.dependencies) {
    const image = add(dep.path ?? `Declared: ${dep.name}`, dep.name, dep.path);
    image.declarations.push(`${dep.type}: ${dep.name}`);
    image.imports.push(...capture.imports.filter((imp) => imp.declared === dep.name));
  }
  if (mode !== 'declared') for (const imp of capture.imports) {
    const key = imp.provider ?? `Unresolved: ${imp.declared ?? 'unknown'}`;
    const image = add(key, imp.provider ?? imp.declared ?? 'Unknown provider', imp.provider);
    if (!image.imports.includes(imp)) image.imports.push(imp);
  }
  return [...images.values()];
}

export function tree(path: string, captures: Map<string, LinkCapture>, expanded: Set<string>, mode: Mode): Row[] {
  const result: Row[] = [];
  const pending: { image: Image; keys: string[]; ancestors: string[]; parent?: string }[] = [
    { image: { key: path, path, name: captures.get(path)?.name ?? path.split('/').at(-1)!, imports: [], declarations: [] }, keys: [path], ancestors: [] },
  ];
  while (pending.length) {
    const { image, keys, ancestors, parent } = pending.pop()!;
    const id = JSON.stringify(keys), cycle = !!image.path && ancestors.includes(image.path);
    result.push({ ...image, id, parent, depth: keys.length - 1, cycle });
    const capture = image.path ? captures.get(image.path) : undefined;
    if (!capture || cycle || !expanded.has(id)) continue;
    for (const child of children(capture, mode).reverse()) {
      pending.push({ image: child, keys: [...keys, child.key], ancestors: [...ancestors, capture.path], parent: id });
    }
  }
  return result;
}
