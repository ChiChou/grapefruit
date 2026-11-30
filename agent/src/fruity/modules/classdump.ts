import ObjC from "frida-objc-bridge";
import { tree, type ClassTree } from "../../common/class-tree.js";
import { demangle } from "@/fruity/lib/swift.js";
import {
  api,
  copyIvars,
  copyProperties,
  copyProtocols,
  copySuperClasses,
  getProtocolMethodExtendedTypes,
  resolveMethod,
  type Ivar,
  type Property,
} from "@/fruity/bridge/runtime.js";

export type { Ivar, Property };

export interface Method {
  name: string;
  impl: string;
  types: string;
}

export interface ClassDetail {
  name: string;
  protocols: string[];
  methods: Method[];
  ownMethods: string[]; // lookup in methods
  proto: string[]; // superclass chain
  ivars: Ivar[];
  module: string;
  properties: Record<string, Property>;
}

interface ClassRef {
  handle: NativePointer;
  name: string;
}

export interface ClassSummary {
  name: string;
  displayName: string;
  swift: boolean;
}

export interface ProtocolSummary {
  name: string;
  displayName: string;
  swift: boolean;
}

export interface ProtocolMethod {
  name: string;
  types: string;
  required: boolean;
  instance: boolean;
}

export interface ProtocolDetail extends ProtocolSummary {
  methods: ProtocolMethod[];
  properties: string[];
  protocols: string[];
  conformers: ClassSummary[];
}

let dataMask: NativePointer | undefined;

function mask() {
  if (dataMask) return dataMask;
  const symbol = Process.getModuleByName("libobjc.A.dylib").findExportByName(
    "objc_debug_class_rw_data_mask",
  );
  return (dataMask = symbol
    ? symbol.readPointer()
    : ptr("0x0000007ffffffff8"));
}

function rawNameAddress(handle: NativePointer) {
  if (Process.pointerSize !== 8) return api.class_getName(handle);
  try {
    const data = handle.add(Process.pointerSize * 4).readPointer().and(mask());
    const flags = data.readU32();
    let ro = data;
    if ((flags & 0xc0000000) !== 0) {
      const tagged = data.add(8).readPointer();
      const ext = !tagged.and(1).isNull();
      ro = tagged.and(mask());
      if (ext) ro = ro.readPointer().and(mask());
    }
    const name = ro.add(24).readPointer();
    return name.isNull() ? null : name;
  } catch {
    return null;
  }
}

function rawName(handle: NativePointer) {
  try {
    return rawNameAddress(handle)?.readUtf8String() ?? null;
  } catch {
    return null;
  }
}

function classes(ownedBy?: ModuleMap): ClassRef[] {
  const count = api.objc_getClassList(NULL, 0);
  const handles = Memory.alloc(count * Process.pointerSize);
  const actual = Math.min(api.objc_getClassList(handles, count), count);
  const result: ClassRef[] = [];
  for (let index = 0; index < actual; index++) {
    const handle = handles.add(index * Process.pointerSize).readPointer();
    const name = rawName(handle);
    if (!name) continue;
    if (ownedBy) {
      const nameAddress = rawNameAddress(handle);
      let path = nameAddress ? ownedBy.findPath(nameAddress) : null;
      if (path === null) {
        const descriptor = handle.add(Process.pointerSize * 8).readPointer();
        path = ownedBy.findPath(descriptor);
      }
      if (path === null) continue;
    }
    result.push({ handle, name });
  }
  return result;
}

function protocolRefs(ownedBy?: ModuleMap) {
  if (!ObjC.available) throw new Error("Objective-C not available");
  const count = Memory.alloc(4);
  count.writeU32(0);
  const handles = api.objc_copyProtocolList(count);
  const result: { handle: NativePointer; name: string }[] = [];
  if (handles.isNull()) return result;
  try {
    for (let index = 0; index < count.readU32(); index++) {
      const handle = handles.add(index * Process.pointerSize).readPointer();
      const address = api.protocol_getName(handle);
      if (address.isNull() || ownedBy && ownedBy.findPath(address) === null) continue;
      const name = address.readUtf8String();
      if (name) result.push({ handle, name });
    }
  } finally {
    api.free(handles);
  }
  return result;
}

function displayName(name: string) {
  if (!/^_?(?:Tt|\$[sS])/.test(name)) return name;
  const value = demangle(name);
  return value === name ? name : value;
}

function owned(scope: string | string[]) {
  if (Array.isArray(scope)) {
    const paths = new Set(scope);
    return new ModuleMap((module) => paths.has(module.path));
  }
  const mainBundle = ObjC.classes.NSBundle.mainBundle();
  const maps: Record<string, ModuleMap> = {
    __global__: new ModuleMap(),
    __app__: new ModuleMap((module) =>
      module.path.startsWith(mainBundle.bundlePath().toString()),
    ),
    __main__: new ModuleMap(
      (module) => module.path === Process.mainModule.path,
    ),
  };
  return Object.prototype.hasOwnProperty.call(maps, scope)
    ? maps[scope]
    : new ModuleMap((module) => module.path === scope);
}

export function classesForModule(path: string) {
  const ownedBy = new ModuleMap((m) => m.path === path);
  if (!ObjC.available) throw new Error("Objective-C not available");
  return classes(ownedBy).map(({ name }) => name);
}

export function entriesForModule(path: string): ClassSummary[] {
  return classes(new ModuleMap((module) => module.path === path)).map(({ name }) => {
    const display = displayName(name);
    return { name, displayName: display, swift: display !== name };
  });
}

export function list(scope: string): string[] {
  return classes(owned(scope)).map(({ name }) => name);
}

export function entries(scope: string | string[]): ClassSummary[] {
  return classes(owned(scope)).map(({ name }) => {
    const display = displayName(name);
    return { name, displayName: display, swift: display !== name };
  });
}

export function protocols(scope: string | string[]): ProtocolSummary[] {
  return protocolRefs(owned(scope)).map(({ name }) => {
    const display = displayName(name);
    return { name, displayName: display, swift: display !== name };
  });
}

export function protocolsForModule(path: string): ProtocolSummary[] {
  return protocolRefs(new ModuleMap((module) => module.path === path)).map(({ name }) => {
    const display = displayName(name);
    return { name, displayName: display, swift: display !== name };
  });
}

function protocolMethods(handle: NativePointer, required: boolean, instance: boolean) {
  const count = Memory.alloc(4);
  count.writeU32(0);
  const rows = api.protocol_copyMethodDescriptionList(handle, required ? 1 : 0, instance ? 1 : 0, count);
  const result: ProtocolMethod[] = [];
  if (rows.isNull()) return result;
  try {
    for (let index = 0; index < count.readU32(); index++) {
      const row = rows.add(index * Process.pointerSize * 2);
      const selector = row.readPointer();
      const types = row.add(Process.pointerSize).readPointer();
      if (selector.isNull()) continue;
      const name = api.sel_getName(selector).readUtf8String();
      if (name) result.push({ name, types: types.isNull() ? "" : types.readUtf8String() ?? "", required, instance });
    }
  } finally {
    api.free(rows);
  }
  return result;
}

export function inspectProtocol(name: string): ProtocolDetail {
  const handle = api.objc_getProtocol(Memory.allocUtf8String(name));
  if (handle.isNull()) throw new Error(`protocol ${name} not found`);
  const methods = [true, false].flatMap((required) => [true, false].flatMap((instance) => protocolMethods(handle, required, instance)));
  const count = Memory.alloc(4);
  count.writeU32(0);
  const properties = api.protocol_copyPropertyList(handle, count);
  const propertyNames: string[] = [];
  if (!properties.isNull()) {
    try {
      for (let index = 0; index < count.readU32(); index++) {
        const property = properties.add(index * Process.pointerSize).readPointer();
        const value = api.property_getName(property).readUtf8String();
        if (value) propertyNames.push(value);
      }
    } finally {
      api.free(properties);
    }
  }
  count.writeU32(0);
  const adopted = api.protocol_copyProtocolList(handle, count);
  const adoptedNames: string[] = [];
  if (!adopted.isNull()) {
    try {
      for (let index = 0; index < count.readU32(); index++) {
        const protocol = adopted.add(index * Process.pointerSize).readPointer();
        const value = api.protocol_getName(protocol).readUtf8String();
        if (value) adoptedNames.push(value);
      }
    } finally {
      api.free(adopted);
    }
  }
  const conformers: ClassSummary[] = [];
  for (const clazz of classes()) {
    count.writeU32(0);
    const list = api.class_copyProtocolList(clazz.handle, count);
    if (list.isNull()) continue;
    let matches = false;
    try {
      for (let index = 0; index < count.readU32(); index++) {
        const protocol = list.add(index * Process.pointerSize).readPointer();
        if (protocol.equals(handle) || api.protocol_getName(protocol).readUtf8String() === name) {
          matches = true;
          break;
        }
      }
    } finally {
      api.free(list);
    }
    if (matches) {
      const display = displayName(clazz.name);
      conformers.push({ name: clazz.name, displayName: display, swift: display !== clazz.name });
    }
  }
  const display = displayName(name);
  return { name, displayName: display, swift: display !== name, methods, properties: propertyNames.sort(), protocols: adoptedNames.sort(), conformers: conformers.sort((a, b) => a.displayName.localeCompare(b.displayName)) };
}

export function inheritance(): ClassTree {
  const refs = classes();
  const parents = new Map<string, string | null>();
  for (const { handle, name } of refs) {
    const superclass = api.class_getSuperclass(handle);
    parents.set(name, superclass.isNull() ? null : rawName(superclass));
  }
  return tree(refs.map(({ name }) => name), (name) => parents.get(name) ?? null);
}

export function inspect(name: string): ClassDetail {
  const clazz = ObjC.classes[name];
  if (!clazz) throw new Error(`class ${name} not found`);

  const methods: Method[] = clazz.$methods.map((sel) => {
    const { imp: impl, types } = resolveMethod(clazz, sel);
    return { name: sel, impl, types };
  });

  const protocols = copyProtocols(clazz);

  // Enrich method type encodings from adopted protocols.
  // Protocol extended types preserve class names (e.g. @"NSString") while
  // class method_getTypeEncoding only has generic id (@).
  if (protocols.length > 0) {
    const protoHandles = protocols
      .map((p) => ObjC.protocols[p])
      .filter((p) => p != null);

    for (const method of methods) {
      const isInstance = method.name.startsWith("- ");
      const bareSel = method.name.substring(2);
      for (const proto of protoHandles) {
        const extTypes =
          getProtocolMethodExtendedTypes(proto.handle, bareSel, true, isInstance) ??
          getProtocolMethodExtendedTypes(proto.handle, bareSel, false, isInstance);
        if (extTypes) {
          method.types = extTypes;
          break;
        }
      }
    }
  }

  const module = clazz.$moduleName;
  const ivars = copyIvars(clazz);
  const proto = copySuperClasses(clazz);
  const properties = copyProperties(clazz);

  return {
    name: name,
    protocols,
    properties,
    methods,
    proto,
    ownMethods: clazz.$ownMethods,
    ivars,
    module,
  };
}
