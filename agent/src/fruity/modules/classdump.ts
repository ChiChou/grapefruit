import ObjC from "frida-objc-bridge";
import { tree, type ClassTree } from "../../common/class-tree.js";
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

export function classesForModule(path: string) {
  const ownedBy = new ModuleMap((m) => m.path === path);
  if (!ObjC.available) throw new Error("Objective-C not available");
  return classes(ownedBy).map(({ name }) => name);
}

export function list(scope: string): string[] {
  const mainBundle = ObjC.classes.NSBundle.mainBundle();

  const moduleMaps: { [key: string]: ModuleMap } = {
    __global__: new ModuleMap(),
    __app__: new ModuleMap((module) =>
      module.path.startsWith(mainBundle.bundlePath().toString()),
    ),
    __main__: new ModuleMap(
      (module) => module.path === Process.mainModule.path,
    ),
  };

  const ownedBy = moduleMaps.hasOwnProperty(scope)
    ? moduleMaps[scope]
    : new ModuleMap((module) => module.path === scope);

  return classes(ownedBy).map(({ name }) => name);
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
