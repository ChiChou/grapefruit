import { headerSize, segments } from "./binary-layout.js";
import { getGlobalExport } from "@/lib/polyfill.js";

const BUF_LEN = 256 * 1024;
const buf = Memory.alloc(BUF_LEN);

function cxaDemangle(name: string): string | null {
  const demangle = new NativeFunction(
    getGlobalExport("__cxa_demangle")!,
    "pointer",
    ["pointer", "pointer", "pointer", "pointer"],
  );

  const len = Memory.alloc(Process.pointerSize);
  const status = Memory.alloc(Process.pointerSize);

  len.writeUInt(BUF_LEN);
  const mangled = Memory.allocUtf8String(name);
  demangle(mangled, buf, len, status);

  const statusValue = status.readUInt();
  if (statusValue == 0) return buf.readUtf8String();
  console.error("__cxa_demangle failed, status: " + statusValue.toString(16));
  return null;
}

export interface ModuleInfo {
  main?: boolean;
  name: string;
  size: number;
  version: string | null;
  path: string;
  base: string;
}

export function modules(): ModuleInfo[] {
  return Process.enumerateModules().map(
    ({ name, version, base, path, size }) => ({
      main: path === Process.mainModule.path,
      name,
      size,
      version,
      path,
      base: base.toString(),
    }),
  );
}

export function resolve(type: "objc" | "module", query: string) {
  const matches = new ApiResolver(type).enumerateMatches(query);
  return type === "module"
    ? matches.map((item) => {
        const [module, symbol] = item.name.split("!", 2);
        return Object.assign({}, item, { module, symbol });
      })
    : matches;
}

export function strings(path: string) {
  const mod = getModule(path);

  // do not include: __objc_methtype
  const valid = [
    "__objc_methname",
    "__cstring",
    "__dlopen_cstrs",
    "__objc_classname",
  ];
  const strings: string[] = [];
  const validSet = new Set(valid);

  for (const section of mod.enumerateSections()) {
    if (!validSet.has(section.name) || section.size <= 0) continue;

    const end = section.address.add(section.size);
    let p = section.address;
    while (p.compare(end) < 0) {
      const str = p.readUtf8String();
      if (!str) break;
      strings.push(str);
      p = p.add(str.length + 1);
    }
  }

  return strings;
}

function loadDemangler() {
  const canidates = [
    "/usr/lib/swift",
    "/System/Library/PrivateFrameworks/Swift/",
  ];
  for (const base of canidates) {
    try {
      return Module.load(`${base}/libswiftDemangle.dylib`);
    } catch (e) {
      continue;
    }
  }
}

let cachedSwiftDemangler: (name: string) => string | null;
function swiftDemangle(name: string) {
  if (cachedSwiftDemangler) return cachedSwiftDemangler(name);
  const mod = loadDemangler();
  if (mod) {
    const demangle = new NativeFunction(
      mod.findExportByName("swift_demangle_getDemangledName")!,
      "uint",
      ["pointer", "pointer", "uint"],
    );
    cachedSwiftDemangler = (name: string) => {
      const len = demangle(
        Memory.allocUtf8String(name),
        buf,
        BUF_LEN,
      ) as number;
      if (!len) return null;
      return buf.readUtf8String(len);
    };
    return cachedSwiftDemangler(name);
  }
  return null;
}

function tryDemangle(name: string): string | null {
  try {
    if (name.startsWith("_Z")) {
      return cxaDemangle(name);
    } else if (name.match(/(_T|_?\$[Ss])[_a-zA-Z0-9$.]+/)) {
      return swiftDemangle(name);
    }
  } catch (e) {}
  return null;
}

// accurate module lookup by path, to avoid name collision
function getModule(path: string) {
  const basename = path.substring(path.lastIndexOf("/") + 1);
  const match = Process.findModuleByName(basename);
  if (match && match.path === path) return match;

  // fallback to linear search
  const first = Process.enumerateModules().find((mod) => mod.path === path);
  if (first) return first;

  throw new Error(`Module not found: ${path}`);
}

export interface Symbol {
  name: string;
  addr: string;
  demangled: string | null;
}

type SymbolType = "f" | "v";

export interface Imported extends Symbol {
  type?: SymbolType;
}

export interface Exported extends Symbol {
  type?: SymbolType;
}

export function imports(path: string, belongs: string): Imported[] {
  return getModule(path)
    .enumerateImports()
    .filter((imp) => imp.module === belongs)
    .map(({ name, address, type }) => {
      const demangled = tryDemangle(name);
      let t: SymbolType | undefined = undefined;
      if (type === "function") {
        t = "f";
      } else if (type === "variable") {
        t = "v";
      }

      return {
        name,
        addr: address?.strip().toString() || "",
        demangled,
        type: t,
      };
    });
}

export function dependencies(path: string) {
  return getModule(path)
    .enumerateDependencies()
    .map((dep) => dep.name);
}

export interface Section {
  name: string;
  addr: string;
  size: number;
}

export function sections(path: string): Section[] {
  return getModule(path)
    .enumerateSections()
    .map((sec) => {
      const { name, address, size } = sec;
      return { name, addr: address.strip().toString(), size };
    });
}

export function symbolicate(p: string) {
  const { moduleName, lineNumber, fileName } = DebugSymbol.fromAddress(ptr(p));
  return {
    file: fileName,
    line: lineNumber,
    mod: moduleName,
  };
}

export function symbols(path: string): Symbol[] {
  return getModule(path)
    .enumerateSymbols()
    .filter((sym) => sym.name !== "<redacted>" && !sym.address.isNull())
    .map((sym) => {
      const { name, address } = sym;
      const demangled = tryDemangle(name);

      return {
        name,
        addr: address.strip().toString(),
        demangled,
      };
    });
}

export function exports(path: string): Exported[] {
  return getModule(path)
    .enumerateExports()
    .filter((exp) => !exp.address.isNull())
    .map(({ name, address, type }) => {
      const demangled = tryDemangle(name);
      return {
        name,
        addr: address.strip().toString(),
        demangled,
        type: type === "function" ? "f" : "v",
      };
    });
}

export interface ImportGroup {
  module: string;
  imports: Imported[];
}

export function importsGrouped(path: string): ImportGroup[] {
  const mod = getModule(path);
  const allImports = mod.enumerateImports();

  // Group imports by module
  const grouped = new Map<string, Imported[]>();
  for (const imp of allImports) {
    const moduleName = imp.module || "(unknown)";
    if (!grouped.has(moduleName)) {
      grouped.set(moduleName, []);
    }

    let t: SymbolType | undefined = undefined;
    if (imp.type === "function") {
      t = "f";
    } else if (imp.type === "variable") {
      t = "v";
    }

    grouped.get(moduleName)!.push({
      name: imp.name,
      addr: imp.address?.strip().toString() || "",
      demangled: tryDemangle(imp.name),
      type: t,
    });
  }

  // Convert to array and sort alphabetically by module name
  const result: ImportGroup[] = [];
  for (const [module, imports] of grouped) {
    result.push({ module, imports });
  }
  result.sort((a, b) => a.module.localeCompare(b.module));

  return result;
}

export interface LayoutSection extends Section {
  id: string;
  segment?: string;
  offset?: string;
  fileSize: number;
  protection: string;
}

export function layout(path: string) {
  const mod = getModule(path), issues: string[] = [];
  let mapped: import('./binary-layout.js').Segment[] = [];
  try {
    const head = mod.base.readByteArray(64);
    if (!head) throw new Error('Cannot read binary header');
    const size = headerSize(head);
    if (size > 64) {
      let cursor = mod.base;
      const end = mod.base.add(size);
      while (cursor.compare(end) < 0) {
        const range = Process.findRangeByAddress(cursor);
        if (!range?.protection.includes('r')) throw new Error('Binary header is not readable');
        cursor = range.base.add(range.size);
      }
    }
    mapped = segments(mod.base.readByteArray(Math.max(64, size))!, mod.base.toString());
  } catch (error) { issues.push(String(error)); }
  const all = mod.enumerateSections();
  const sections: LayoutSection[] = all.slice(0, 8192).map((sec) => {
    const segment = mapped.find((s) => sec.address.compare(ptr(s.address)) >= 0 && sec.address.add(sec.size).compare(ptr(s.address).add(s.size)) <= 0);
    const relative = segment ? Number(BigInt(sec.address.toString()) - BigInt(segment.address)) : 0;
    const backed = segment ? Math.max(0, Math.min(sec.size, segment.fileSize - relative)) : 0;
    return { id: sec.id, name: sec.name, addr: sec.address.toString(), size: sec.size, segment: segment?.name, offset: backed && segment ? `0x${(BigInt(segment.offset) + BigInt(relative)).toString(16)}` : undefined, fileSize: backed, protection: Process.findRangeByAddress(sec.address)?.protection ?? '---' };
  });
  return { capturedAt: Date.now(), path, base: mod.base.toString(), size: mod.size, segments: mapped, sections, partial: all.length > sections.length, issues };
}

export function points(path: string, address: string, size: number) {
  if (!Number.isSafeInteger(size) || size <= 0) throw new Error('Invalid symbol window');
  const mod = getModule(path), start = ptr(address), end = start.add(size);
  if (start.compare(mod.base) < 0 || end.compare(mod.base.add(mod.size)) > 0) throw new Error('Symbol window outside module');
  const all = mod.enumerateSymbols().filter((s) => s.address.compare(start) >= 0 && s.address.compare(end) < 0 && s.name !== '<redacted>');
  return { items: all.slice(0, 2000).map((s) => ({ name: s.name, address: s.address.toString(), type: s.type })), total: all.length };
}

export interface LinkCapture {
  path: string;
  name: string;
  capturedAt: number;
  dependencies: { name: string; type: string; path?: string }[];
  imports: { name: string; declared?: string; provider?: string; address?: string; type: string }[];
  partial: boolean;
  issues: string[];
}

export function links(path: string): LinkCapture {
  const mod = getModule(path), modules = Process.enumerateModules(), owners = new ModuleMap();
  const result: LinkCapture = { path, name: mod.name, capturedAt: Date.now(), dependencies: [], imports: [], partial: false, issues: [] };
  try {
    const all = mod.enumerateDependencies();
    result.partial ||= all.length > 512;
    result.dependencies = all.slice(0, 512).map((dep) => {
      const candidates = modules.filter((m) => m.path === dep.name || m.name === dep.name);
      return { name: dep.name, type: dep.type, path: candidates.length === 1 ? candidates[0].path : undefined };
    });
  } catch (error) { result.issues.push(`Dependencies: ${error}`); }
  try {
    const all = mod.enumerateImports();
    result.partial ||= all.length > 5000;
    result.imports = all.slice(0, 5000).map((imp) => {
      const address = imp.address?.strip();
      return { name: imp.name, declared: imp.module, provider: address ? owners.findPath(address) ?? undefined : undefined, address: address?.toString(), type: imp.type ?? "unknown" };
    });
  } catch (error) { result.issues.push(`Imports: ${error}`); }
  result.capturedAt = Date.now();
  return result;
}


export function functions(path: string) {
  const mod = getModule(path);
  return mod.enumerateSymbols().filter((symbol) => symbol.type === "function" && !symbol.address.isNull()).map((symbol) => ({
    address: symbol.address.strip().toString(), size: symbol.size ?? 0, name: symbol.name === "<redacted>" ? "" : symbol.name,
  }));
}

export function index(path: string) {
  const mod = getModule(path);
  return mod.enumerateSymbols().filter((symbol) => symbol.name !== "<redacted>" && !symbol.address.isNull()).map((symbol) => ({
    address: symbol.address.strip().toString(), size: symbol.size ?? 0, name: symbol.name, kind: symbol.type,
  }));
}
