import type { Archive, Field } from './keyed-archive';

export const maxSize = 16 * 1024 * 1024;
const magic = new TextEncoder().encode('NIBArchive');
export const detects = (bytes: Uint8Array) => magic.every((byte, i) => bytes[i] === byte);

export type Frame = { x: number; y: number; width: number; height: number };
export type Color = { system?: string; red?: number; green?: number; blue?: number; white?: number; alpha: number };
export type View = {
  id: number;
  type: string;
  className?: string;
  codeBacked?: boolean;
  frame: Frame;
  children: View[];
  text?: string;
  placeholder?: string;
  fontSize?: number;
  fontWeight?: number;
  textColor?: Color;
  background?: Color;
  alpha: number;
  hidden: boolean;
  on?: boolean;
  value?: number;
  alignment?: number;
  contentMode?: number;
};
export type Scene = { roots: View[]; width: number; height: number; count: number; issues: string[] };

export function inspect(bytes: Uint8Array): Archive {
  if (!detects(bytes) || bytes.length < 50) throw new Error('Not a complete NIBArchive header');
  if (bytes.length > maxSize) throw new Error('NIB exceeds the 16 MiB inspection limit');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const u32 = (at: number) => view.getUint32(at, true);
  if (u32(10) !== 1 || ![9, 10].includes(u32(14))) throw new Error(`Unsupported NIBArchive version ${u32(10)} / ${u32(14)}`);
  const sections = [18, 26, 34, 42].map(at => ({ count: u32(at), offset: u32(at + 4) }));
  const caps = [10000, 50000, 50000, 10000];
  sections.forEach((section, i) => {
    if (section.count > caps[i]) throw new Error('NIB table exceeds inspection limits');
    if (section.offset < 50 || section.offset > bytes.length) throw new Error('Invalid NIB table offset');
  });
  let pos = 0, end = 0;
  const take = (size: number) => {
    if (!Number.isSafeInteger(size) || size < 0 || pos + size > end) throw new Error(`Truncated NIB table at byte ${pos}`);
    const at = pos; pos += size; return at;
  };
  const table = (id: number) => {
    pos = sections[id].offset;
    end = Math.min(bytes.length, ...sections.filter(s => s.offset > pos).map(s => s.offset));
    if (sections[id].count && sections.some((s, i) => i !== id && s.count && s.offset === pos)) throw new Error('Overlapping NIB tables');
  };
  const variable = () => {
    let value = 0;
    for (let shift = 0; shift < 35; shift += 7) {
      const byte = bytes[take(1)]; value += (byte & 127) * 2 ** shift;
      if (byte & 128) {
        if (value > 0xffffffff) throw new Error('NIB integer exceeds 32 bits');
        return value;
      }
    }
    throw new Error('Unterminated NIB integer');
  };
  const decode = new TextDecoder('utf-8', { fatal: true });
  const text = (length: number) => {
    if (length > 65536) throw new Error('NIB name exceeds 64 KiB');
    return decode.decode(bytes.subarray(take(length), pos));
  };
  table(0);
  const objects = Array.from({ length: sections[0].count }, () => ({ clazz: variable(), start: variable(), count: variable() }));
  table(1);
  const keys = Array.from({ length: sections[1].count }, () => text(variable()));
  table(3);
  const classes = Array.from({ length: sections[3].count }, () => {
    const length = variable(), extras = variable();
    take(extras * 4);
    const name = text(length);
    return name.endsWith('\0') ? name.slice(0, -1) : name;
  });
  table(2);
  const values: Field[] = [];
  for (let i = 0; i < sections[2].count; i++) {
    const key = variable();
    if (key >= keys.length) throw new Error('Invalid NIB key reference');
    const type = bytes[take(1)];
    let value: string, target: number | undefined;
    switch (type) {
      case 0: value = String(view.getInt8(take(1))); break;
      case 1: value = String(view.getInt16(take(2), true)); break;
      case 2: value = String(view.getInt32(take(4), true)); break;
      case 3: value = String(view.getBigInt64(take(8), true)); break;
      case 4: value = 'true'; break;
      case 5: value = 'false'; break;
      case 6: value = String(view.getFloat32(take(4), true)); break;
      case 7: value = String(view.getFloat64(take(8), true)); break;
      case 8: {
        const length = variable(), offset = take(length);
        const sample = bytes.subarray(offset, offset + Math.min(length, 2048));
        let decoded: string | undefined;
        try { decoded = decode.decode(sample); } catch { /* Arbitrary binary payload. */ }
        const printable = decoded !== undefined && [...decoded].every(char => char.charCodeAt(0) >= 32 || [9, 10, 13].includes(char.charCodeAt(0)));
        value = printable
          ? JSON.stringify(decoded) : [...sample.subarray(0, 64)].map(byte => byte.toString(16).padStart(2, '0')).join(' ');
        value += ` (${length} bytes${length > sample.length || !printable && length > 64 ? ', preview' : ''})`;
        break;
      }
      case 9: value = 'nil'; break;
      case 10:
        target = u32(take(4));
        if (target >= objects.length) throw new Error('Invalid NIB object reference');
        value = `#${target}`; break;
      default: throw new Error(`Unsupported NIB value type ${type} at byte ${pos - 1}`);
    }
    values.push({ name: keys[key], value, target });
  }
  let fields = 0;
  const nodes = objects.map((object, id) => {
    if (object.clazz >= classes.length || object.start + object.count > values.length) throw new Error('Invalid NIB object table entry');
    fields += object.count;
    if (fields > 50000) throw new Error('NIB expanded attributes exceed 50,000');
    const entries = values.slice(object.start, object.start + object.count).map(field => ({ ...field }));
    return { id, type: classes[object.clazz], summary: entries.find(field => field.name === 'NS.bytes')?.value ?? `${entries.length} encoded attributes`, fields: entries, incoming: [] as number[] };
  });
  let edges = 0, cycles = 0;
  for (const node of nodes) for (const field of node.fields) if (field.target !== undefined) {
    edges++;
    const incoming = nodes[field.target].incoming;
    if (!incoming.includes(node.id)) incoming.push(node.id);
  }
  const seen = new Set<number>(), active = new Set<number>();
  for (const node of nodes) {
    if (seen.has(node.id)) continue;
    const stack = [{ id: node.id, index: 0 }];
    active.add(node.id);
    while (stack.length) {
      const entry = stack[stack.length - 1], fields = nodes[entry.id].fields;
      if (entry.index >= fields.length) { active.delete(entry.id); seen.add(entry.id); stack.pop(); continue; }
      const field = fields[entry.index++];
      if (field.target === undefined) continue;
      if (active.has(field.target)) { field.cycle = true; cycles++; }
      else if (!seen.has(field.target)) { active.add(field.target); stack.push({ id: field.target, index: 0 }); }
    }
  }
  return { nodes, roots: nodes.length ? [{ name: 'NIB root', value: '#0', target: 0 }] : [], edges, cycles, issues: [] };
}

const entry = (archive: Archive, id: number, name: string) => archive.nodes[id]?.fields.find(field => field.name === name);
const ref = (archive: Archive, id: number, name: string) => entry(archive, id, name)?.target;
const num = (archive: Archive, id: number, name: string) => {
  const value = Number(entry(archive, id, name)?.value);
  return Number.isFinite(value) ? value : undefined;
};
const flag = (archive: Archive, id: number, name: string) => entry(archive, id, name)?.value === 'true';
const bool = (archive: Archive, id: number, name: string) => {
  const value = entry(archive, id, name)?.value;
  return value === 'true' ? true : value === 'false' ? false : undefined;
};
const data = (field?: Field) => {
  const match = field?.value.match(/^((?:[0-9a-f]{2}(?: |$))+)/i);
  if (!match) return;
  const values = match[1].trim().split(/\s+/).map(value => Number.parseInt(value, 16));
  return values.every(Number.isFinite) ? new Uint8Array(values) : undefined;
};
const doubles = (field?: Field) => {
  const bytes = data(field);
  if (!bytes || bytes[0] !== 7 || (bytes.length - 1) % 8) return;
  const view = new DataView(bytes.buffer, bytes.byteOffset + 1, bytes.byteLength - 1);
  const values = Array.from({ length: view.byteLength / 8 }, (_, index) => view.getFloat64(index * 8, true));
  return values.every(Number.isFinite) ? values : undefined;
};
const text = (archive: Archive, id?: number) => {
  if (id === undefined) return;
  const value = archive.nodes[id]?.fields.find(field => field.name === 'NS.bytes')?.value;
  const match = value?.match(/^("(?:[^"\\]|\\.)*") \(\d+ bytes/);
  if (!match) return archive.nodes[id]?.type === 'NSString' ? archive.nodes[id].summary : undefined;
  try { return JSON.parse(match[1]) as string; } catch { return; }
};
const color = (archive: Archive, id?: number): Color | undefined => {
  if (id === undefined || archive.nodes[id]?.type !== 'UIColor') return;
  const system = text(archive, ref(archive, id, 'UISystemColorName'));
  const alpha = num(archive, id, 'UIAlpha') ?? num(archive, id, 'NSAlpha') ?? 1;
  if (system) return { system, alpha };
  const white = num(archive, id, 'UIWhite') ?? num(archive, id, 'NSWhite');
  if (white !== undefined) return { white, alpha };
  const red = num(archive, id, 'UIRed') ?? num(archive, id, 'NSRed');
  const green = num(archive, id, 'UIGreen') ?? num(archive, id, 'NSGreen');
  const blue = num(archive, id, 'UIBlue') ?? num(archive, id, 'NSBlue');
  return red !== undefined && green !== undefined && blue !== undefined ? { red, green, blue, alpha } : undefined;
};
const frame = (archive: Archive, id: number): Frame | undefined => {
  const direct = doubles(entry(archive, id, 'UIFrame'));
  if (direct?.length === 4) return { x: direct[0], y: direct[1], width: direct[2], height: direct[3] };
  const bounds = doubles(entry(archive, id, 'UIBounds'));
  const center = doubles(entry(archive, id, 'UICenter'));
  if (bounds?.length !== 4 || center?.length !== 2) return;
  return { x: center[0] - bounds[2] / 2, y: center[1] - bounds[3] / 2, width: bounds[2], height: bounds[3] };
};
const list = (archive: Archive, id?: number) => id === undefined ? [] : archive.nodes[id]?.fields.flatMap(field => field.target === undefined ? [] : [field.target]) ?? [];

export function scene(archive: Archive): Scene {
  const issues: string[] = [];
  const frames = new Map<number, Frame>();
  for (const node of archive.nodes) {
    const value = frame(archive, node.id);
    if (value && value.width >= 0 && value.height >= 0 && value.width <= 100000 && value.height <= 100000) frames.set(node.id, value);
  }
  const childIds = new Set<number>();
  for (const id of frames.keys()) for (const child of list(archive, ref(archive, id, 'UISubviews'))) if (frames.has(child)) childIds.add(child);
  const top = list(archive, ref(archive, 0, 'UINibTopLevelObjectsKey')).filter(id => frames.has(id));
  const roots = (top.length ? top : [...frames.keys()].filter(id => !childIds.has(id))).slice(0, 64);
  const active = new Set<number>();
  let count = 0;
  const build = (id: number, depth: number): View | undefined => {
    const node = archive.nodes[id], value = frames.get(id);
    if (!node || !value || depth > 64 || count >= 10000) return;
    if (active.has(id)) { issues.push(`Subview cycle at object #${id}`); return; }
    active.add(id); count++;
    const children = list(archive, ref(archive, id, 'UISubviews')).flatMap(child => {
      const result = build(child, depth + 1);
      return result ? [result] : [];
    });
    active.delete(id);
    const font = ref(archive, id, 'UIFont');
    const content = list(archive, ref(archive, id, 'UIButtonStatefulContent')).find(item => archive.nodes[item]?.type === 'UIButtonContent');
    const original = text(archive, ref(archive, id, 'UIOriginalClassName'));
    const className = text(archive, ref(archive, id, 'UIClassName'));
    return {
      id,
      type: original ?? node.type,
      className,
      codeBacked: node.type === 'UIClassSwapper' && !!className && className !== original,
      frame: value,
      children,
      text: text(archive, ref(archive, id, 'UIText')) ?? text(archive, ref(archive, id, 'UITitle')) ?? text(archive, content === undefined ? undefined : ref(archive, content, 'UITitle')),
      placeholder: text(archive, ref(archive, id, 'UIPlaceholder')),
      fontSize: font === undefined ? undefined : num(archive, font, 'UIFontPointSize') ?? num(archive, font, 'NSSize'),
      fontWeight: font === undefined ? undefined : num(archive, font, 'UIFontTraits'),
      textColor: color(archive, ref(archive, id, 'UITextColor')) ?? color(archive, content === undefined ? undefined : ref(archive, content, 'UITitleColor')),
      background: color(archive, ref(archive, id, 'UIBackgroundColor')),
      alpha: num(archive, id, 'UIAlpha') ?? 1,
      hidden: flag(archive, id, 'UIHidden'),
      on: bool(archive, id, 'UISwitchOn'),
      value: num(archive, id, 'UIValue'),
      alignment: num(archive, id, 'UITextAlignment'),
      contentMode: num(archive, id, 'UIContentMode'),
    };
  };
  const views = roots.flatMap(id => {
    const value = build(id, 0);
    return value ? [value] : [];
  });
  const width = Math.max(1, ...views.map(view => view.frame.width));
  const height = Math.max(1, ...views.map(view => view.frame.height));
  if (!views.length) issues.push('No view geometry was found in this archive.');
  return { roots: views, width, height, count, issues: [...new Set(issues)].slice(0, 100) };
}

export function links(archive: Archive) {
  const names = archive.nodes.flatMap(node => node.fields.flatMap(field => {
    if (field.name !== 'UINibName') return [];
    const name = text(archive, field.target)?.trim();
    if (!name || name.includes('/') || name.includes('\\')) return [];
    return [name.endsWith('.nib') ? name : `${name}.nib`];
  }));
  return [...new Set(names)].slice(0, 64);
}
