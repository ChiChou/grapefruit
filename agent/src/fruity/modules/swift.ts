import {
  TargetClassDescriptor,
  TargetProtocolConformanceDescriptor,
  TargetProtocolDescriptor,
} from "frida-swift-bridge/dist/abi/metadata.js";
import {
  ContextDescriptorKind,
  MethodDescriptorKind,
  ProtocolClassConstraint,
} from "frida-swift-bridge/dist/abi/metadatavalues.js";
import { RelativeDirectPointer, RelativeIndirectablePointer } from "frida-swift-bridge/dist/basic/relativepointer.js";
import { FieldDescriptor } from "frida-swift-bridge/dist/reflection/records.js";

import { bt, type BaseMessage } from "@/common/hooks/context.js";
import { demangle } from "@/fruity/lib/swift.js";
import { entries as objcClasses, protocols as objcProtocols } from "@/fruity/modules/classdump.js";

export type SwiftKind = "class" | "struct" | "enum" | "protocol";
export type SwiftABIType =
  | "pointer"
  | "int"
  | "uint"
  | "int8"
  | "uint8"
  | "int16"
  | "uint16"
  | "int32"
  | "uint32"
  | "int64"
  | "uint64"
  | "bool";

export interface SwiftModule {
  name: string;
  path: string;
  count: number;
  classes: number;
  structs: number;
  enums: number;
  protocols: number;
  skipped: number;
  main: boolean;
}

export interface SwiftType {
  id: string;
  name: string;
  module: string;
  modulePath: string;
  kind: SwiftKind;
  generic: boolean;
  fieldCount: number;
  conformanceCount: number;
  methodCount: number;
  objcClass?: string;
  objcProtocol?: string;
}

export interface SwiftField {
  name: string;
  type?: string;
  mutable?: boolean;
}

export interface SwiftPrototype {
  args: SwiftABIType[];
  returns: SwiftABIType | "void";
  source: "signature";
}

export interface SwiftMethod {
  address: string;
  name: string;
  kind: string;
  prototype?: SwiftPrototype;
}

export interface SwiftDetail extends SwiftType {
  descriptor: string;
  fields: SwiftField[];
  conformances: string[];
  methods: SwiftMethod[];
  requirements?: number;
  classOnly?: boolean;
}

export interface SwiftHookPrototype {
  args: SwiftABIType[];
  returns: SwiftABIType | "void";
}

interface RecordType {
  id: string;
  name: string;
  module: string;
  modulePath: string;
  kind: SwiftKind;
  generic: boolean;
  descriptor: NativePointer;
  fields: SwiftField[];
  fieldsLoaded: boolean;
  conformances: Set<string>;
  methods: SwiftMethod[];
  methodsLoaded: boolean;
  requirements?: number;
  classOnly?: boolean;
}

interface Capture {
  modules: SwiftModule[];
  types: Map<string, RecordType>;
  byModule: Map<string, RecordType[]>;
}

interface SwiftSymbol {
  address: string;
  name: string;
}

const hooks = new Map<string, InvocationListener>();
const symbols = new Map<string, SwiftSymbol[]>();
let capture: Capture | undefined;
let getSection: NativeFunction<NativePointer, [NativePointer, NativePointer, NativePointer, NativePointer]> | undefined;
let objcTypes: Map<string, string> | undefined;
let objcProtocolTypes: Map<string, string> | undefined;

const kindNames: Record<number, SwiftKind | undefined> = {
  [ContextDescriptorKind.Class]: "class",
  [ContextDescriptorKind.Struct]: "struct",
  [ContextDescriptorKind.Enum]: "enum",
};

const methodNames: Record<number, string> = {
  [MethodDescriptorKind.Method]: "Method",
  [MethodDescriptorKind.Init]: "Init",
  [MethodDescriptorKind.Getter]: "Getter",
  [MethodDescriptorKind.Setter]: "Setter",
  [MethodDescriptorKind.ModifyCoroutine]: "Modify coroutine",
  [MethodDescriptorKind.ReadCoroutine]: "Read coroutine",
};

function sectionApi() {
  if (getSection) return getSection;
  const module = Process.getModuleByName("libmacho.dylib");
  getSection = new NativeFunction(module.getExportByName("getsectiondata"), "pointer", ["pointer", "pointer", "pointer", "pointer"]);
  return getSection;
}

function section(module: Module, name: string) {
  const size = Memory.alloc(Process.pointerSize);
  size.writePointer(NULL);
  const address = sectionApi()(module.base, Memory.allocUtf8String("__TEXT"), Memory.allocUtf8String(name), size);
  const length = Process.pointerSize === 8 ? size.readU64().toNumber() : size.readU32();
  return { address, length };
}

function relative(address: NativePointer) {
  return RelativeDirectPointer.From(address)?.get() ?? null;
}

function boundedString(address: NativePointer, max = 2048) {
  if (address.isNull()) return;
  const range = Process.findRangeByAddress(address);
  if (!range) return;
  const available = range.base.add(range.size).sub(address).toUInt32();
  const bytes = address.readByteArray(Math.min(max, available));
  if (!bytes || !new Uint8Array(bytes).includes(0)) return;
  const value = address.readCString();
  return value && value.length <= max ? value : undefined;
}

function name(descriptor: NativePointer) {
  const address = relative(descriptor.add(8));
  return address ? boundedString(address, 1024) : undefined;
}

function moduleName(descriptor: NativePointer) {
  let current = descriptor;
  for (let depth = 0; depth < 64; depth++) {
    try {
      if ((current.readU32() & 0x1f) === ContextDescriptorKind.Module) return name(current);
      const parent = RelativeIndirectablePointer.From(current.add(4))?.get();
      if (!parent || parent.isNull()) return;
      current = parent;
    } catch {
      return;
    }
  }
}

function fieldType(address: NativePointer) {
  try {
    const first = address.readU8();
    if (first === 1) {
      const descriptor = relative(address.add(1));
      return descriptor ? name(descriptor) : undefined;
    }
    if (first < 0x20 || first > 0x7e) return;
    const mangled = boundedString(address);
    if (!mangled || !/^[A-Za-z0-9_$]+$/.test(mangled)) return;
    const value = demangle(`_$s${mangled}`);
    return value === `_$s${mangled}` ? undefined : value;
  } catch {
    return;
  }
}

function fields(descriptor: NativePointer): SwiftField[] {
  try {
    const pointer = relative(descriptor.add(16));
    if (!pointer) return [];
    const value = new FieldDescriptor(pointer);
    if (value.numFields > 4096) return [];
    return value.getFields().flatMap((field) => {
      try {
        return [{
          name: field.fieldName,
          type: field.mangledTypeName ? fieldType(field.mangledTypeName.get()) : undefined,
          mutable: field.isVar,
        }];
      } catch {
        return [];
      }
    });
  } catch {
    return [];
  }
}

const abiNames: Record<string, SwiftABIType | "void"> = {
  "()": "void",
  "Swift.Void": "void",
  "Swift.Int": "int64",
  "Swift.UInt": "uint64",
  "Swift.Int8": "int8",
  "Swift.UInt8": "uint8",
  "Swift.Int16": "int16",
  "Swift.UInt16": "uint16",
  "Swift.Int32": "int32",
  "Swift.UInt32": "uint32",
  "Swift.Int64": "int64",
  "Swift.UInt64": "uint64",
  "Swift.Bool": "bool",
  "Swift.UnsafeRawPointer": "pointer",
  "Swift.UnsafeMutableRawPointer": "pointer",
  "Swift.OpaquePointer": "pointer",
};

function prototype(signature: string): SwiftPrototype | undefined {
  const match = /\(([^()]*)\)\s*->\s*(\(\)|[A-Za-z_$][\w.$]*)\s*$/.exec(signature);
  if (!match) return;
  const source = match[1].trim();
  const names = source ? source.split(/,\s*/).map((part) => {
    const value = /^(?:[^:]+:\s*)?([A-Za-z_$][\w.$]*)$/.exec(part.trim());
    return value?.[1];
  }) : [];
  if (names.some((value) => !value)) return;
  const args = names.map((value) => abiNames[value!]);
  const returns = abiNames[match[2]];
  if (!returns || args.some((value) => !value || value === "void")) return;
  return { args: args as SwiftABIType[], returns, source: "signature" };
}

function swiftSymbols(modulePath: string): SwiftSymbol[] {
  const cached = symbols.get(modulePath);
  if (cached) return cached;
  const module = Process.enumerateModules().find((item) => item.path === modulePath);
  if (!module) return [];
  const seen = new Set<string>();
  const values = module.enumerateSymbols().flatMap((item) => {
    try {
      if (!/^_?(?:\$s|\$S|_T)/.test(item.name) || item.address.isNull()) return [];
      const address = item.address.strip();
      const key = address.toString();
      if (seen.has(key)) return [];
      const range = Process.findRangeByAddress(address);
      if (!range?.protection.includes("x")) return [];
      seen.add(key);
      return [{ address: key, name: demangle(item.name) }];
    } catch {
      return [];
    }
  });
  symbols.set(modulePath, values);
  return values;
}

function symbolKind(value: string) {
  if (value.includes("protocol witness for")) return "Protocol witness";
  if (value.includes(".init(")) return "Init";
  if (value.includes(".getter")) return "Getter";
  if (value.includes(".setter")) return "Setter";
  if (value.includes(".modify")) return "Modify coroutine";
  if (value.includes(".read")) return "Read coroutine";
  return "Function";
}

function callableSymbol(value: string) {
  return !/^(?:associated type descriptor|base conformance descriptor|direct field offset|full type metadata|lazy cache variable|metadata base offset|method descriptor|module descriptor|nominal type descriptor|property descriptor|protocol conformance descriptor|protocol descriptor|protocol requirements base descriptor|protocol witness table|reflection metadata field descriptor|type metadata for|value witness table)\b/.test(value);
}

function symbolMethods(value: RecordType): SwiftMethod[] {
  const image = value.module.replace(/\.(?:dylib|framework)$/i, "");
  const qualified = new Set([`${image}.${value.name}`, `${value.module}.${value.name}`]);
  const boundaries = Array.from(qualified, (candidate) => new RegExp(`(^|[^A-Za-z0-9_$])${candidate.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:[.(]|$)`));
  return swiftSymbols(value.modulePath).flatMap((item) => {
    if (!callableSymbol(item.name) || !boundaries.some((boundary) => boundary.test(item.name))) return [];
    return [{
      address: item.address,
      name: item.name,
      kind: symbolKind(item.name),
      prototype: prototype(item.name),
    }];
  });
}

function discoveredMethods(value: RecordType) {
  const merged = new Map(value.methods.map((item) => [item.address, item]));
  for (const item of symbolMethods(value)) merged.set(item.address, item);
  return Array.from(merged.values()).sort((a, b) => a.name.localeCompare(b.name));
}

function symbol(address: NativePointer) {
  const value = DebugSymbol.fromAddress(address).name;
  if (!value) return address.toString();
  return /^_?(?:\$s|\$S|_T)/.test(value) ? demangle(value) : value;
}

function methods(descriptor: NativePointer, generic: boolean): SwiftMethod[] {
  if (generic) return [];
  try {
    const value = new TargetClassDescriptor(descriptor);
    return value.getMethodDescriptors().flatMap((method) => {
      try {
        const address = method.impl.get().strip();
        const methodName = symbol(address);
        return [{
          address: address.toString(),
          name: methodName,
          kind: methodNames[method.flags.getKind()] ?? "Method",
          prototype: prototype(methodName),
        }];
      } catch {
        return [];
      }
    });
  } catch {
    return [];
  }
}

function descriptor(record: NativePointer, module: Module): RecordType | undefined {
  const address = relative(record);
  if (!address) return;
  const flags = address.readU32();
  const kind = kindNames[flags & 0x1f];
  if (!kind) return;
  const typeName = name(address);
  if (!typeName) return;
  const generic = (flags & 0x80) !== 0;
  return {
    id: address.strip().toString(),
    name: typeName,
    module: moduleName(address) ?? module.name,
    modulePath: module.path,
    kind,
    generic,
    descriptor: address,
    fields: [],
    fieldsLoaded: false,
    conformances: new Set(),
    methods: [],
    methodsLoaded: kind !== "class",
  };
}

function protocol(record: NativePointer, module: Module): RecordType | undefined {
  const address = relative(record);
  if (!address) return;
  const value = new TargetProtocolDescriptor(address);
  return {
    id: address.strip().toString(),
    name: value.name,
    module: moduleName(address) ?? module.name,
    modulePath: module.path,
    kind: "protocol",
    generic: false,
    descriptor: address,
    fields: [],
    fieldsLoaded: true,
    conformances: new Set(),
    methods: [],
    methodsLoaded: true,
    requirements: value.numRequirements,
    classOnly: value.getProtocolContextDescriptorFlags().getClassConstraint() === ProtocolClassConstraint.Class,
  };
}

function records(module: Module, sectionName: string, parse: (record: NativePointer, module: Module) => RecordType | undefined) {
  const result: RecordType[] = [];
  let skipped = 0;
  try {
    const source = section(module, sectionName);
    if (source.address.isNull() || source.length <= 0 || source.length > 256 * 1024 * 1024) return { result, skipped };
    const count = Math.floor(source.length / 4);
    for (let index = 0; index < count; index++) {
      try {
        const value = parse(source.address.add(index * 4), module);
        if (value) result.push(value);
        else skipped++;
      } catch {
        skipped++;
      }
    }
  } catch {
    skipped++;
  }
  return { result, skipped };
}

function conformances(module: Module, types: Map<string, RecordType>, protocols: Map<string, RecordType>) {
  try {
    const source = section(module, "__swift5_proto");
    if (source.address.isNull() || source.length <= 0 || source.length > 256 * 1024 * 1024) return;
    const count = Math.floor(source.length / 4);
    for (let index = 0; index < count; index++) {
      try {
        const pointer = relative(source.address.add(index * 4));
        if (!pointer) continue;
        const value = new TargetProtocolConformanceDescriptor(pointer);
        const type = types.get(value.getTypeDescriptor()?.strip().toString());
        if (!type || value.protocol.isNull()) continue;
        const protocolId = value.protocol.strip().toString();
        const protocol = protocols.get(protocolId);
        const protocolName = protocol?.name ?? new TargetProtocolDescriptor(value.protocol).name;
        if (protocolName) type.conformances.add(protocolName);
      } catch {
        continue;
      }
    }
  } catch {
    return;
  }
}

function scan(): Capture {
  if (Process.platform !== "darwin" || Process.arch !== "arm64") throw new Error("Swift Runtime requires an arm64 or arm64e Apple process");
  const moduleRows: SwiftModule[] = [];
  for (const module of Process.enumerateModules()) {
    try {
      const concrete = Math.floor(section(module, "__swift5_types").length / 4);
      const protocols = Math.floor(section(module, "__swift5_protos").length / 4);
      const count = concrete + protocols;
      if (!count) continue;
      moduleRows.push({
        name: module.name,
        path: module.path,
        count,
        classes: 0,
        structs: 0,
        enums: 0,
        protocols,
        skipped: 0,
        main: module.path === Process.mainModule.path,
      });
    } catch {
      continue;
    }
  }
  return {
    modules: moduleRows.sort((a, b) => Number(b.main) - Number(a.main) || a.name.localeCompare(b.name)),
    types: new Map(),
    byModule: new Map(),
  };
}

function data() {
  return capture ??= scan();
}

function objcMap() {
  if (objcTypes) return objcTypes;
  objcTypes = new Map();
  try {
    for (const value of objcClasses("__global__")) {
      if (!value.swift) continue;
      objcTypes.set(value.displayName, value.name);
    }
  } catch {
    return objcTypes;
  }
  return objcTypes;
}

function objcClass(value: RecordType) {
  if (value.kind !== "class") return;
  const map = objcMap();
  return map.get(`${value.module}.${value.name}`) ?? map.get(value.name);
}

function objcProtocol(value: RecordType) {
  if (value.kind !== "protocol") return;
  if (!objcProtocolTypes) {
    objcProtocolTypes = new Map();
    try {
      for (const protocol of objcProtocols("__global__")) {
        if (protocol.swift) objcProtocolTypes.set(protocol.displayName, protocol.name);
      }
    } catch {
      return;
    }
  }
  return objcProtocolTypes.get(`${value.module}.${value.name}`) ?? objcProtocolTypes.get(value.name);
}

function summary(value: RecordType): SwiftType {
  const image = Process.findModuleByAddress(value.descriptor);
  return {
    id: image ? `swift:${encodeURIComponent(value.modulePath)}:${value.descriptor.sub(image.base)}` : value.id,
    name: value.name,
    module: value.module,
    modulePath: value.modulePath,
    kind: value.kind,
    generic: value.generic,
    fieldCount: value.fields.length,
    conformanceCount: value.conformances.size,
    methodCount: value.methods.length,
    objcClass: objcClass(value),
    objcProtocol: objcProtocol(value),
  };
}

export function modules(): SwiftModule[] {
  return data().modules;
}

export function types(modulePath: string): SwiftType[] {
  const cached = data().byModule.get(modulePath);
  if (cached) return cached.map(summary).sort((a, b) => a.name.localeCompare(b.name));
  const module = Process.enumerateModules().find((item) => item.path === modulePath);
  if (!module) throw new Error(`Swift module ${modulePath} is no longer loaded`);
  const found = records(module, "__swift5_types", descriptor);
  const protocols = records(module, "__swift5_protos", protocol);
  const values = [...found.result, ...protocols.result];
  const protocolMap = new Map<string, RecordType>();
  for (const value of values) {
    data().types.set(value.id, value);
    if (value.kind === "protocol") protocolMap.set(value.id, value);
  }
  data().byModule.set(modulePath, values);
  conformances(module, data().types, protocolMap);
  const row = data().modules.find((item) => item.path === modulePath);
  if (row) {
    row.classes = values.filter((value) => value.kind === "class").length;
    row.structs = values.filter((value) => value.kind === "struct").length;
    row.enums = values.filter((value) => value.kind === "enum").length;
    row.protocols = protocols.result.length;
    row.skipped = found.skipped + protocols.skipped;
  }
  return values.map(summary).sort((a, b) => a.name.localeCompare(b.name));
}

function modulePaths(scope: string) {
  if (!scope.startsWith("__")) return [scope];
  const rows = data().modules;
  if (scope === "__global__") return rows.map((row) => row.path);
  if (scope === "__main__") return [Process.mainModule.path];
  const main = Process.mainModule.path;
  const marker = ".app/";
  const index = main.indexOf(marker);
  const root = index >= 0 ? main.slice(0, index + marker.length) : main.slice(0, main.lastIndexOf("/") + 1);
  return rows.filter((row) => row.path.startsWith(root)).map((row) => row.path);
}

export function list(scope: string | string[]): SwiftType[] {
  return (Array.isArray(scope) ? [...new Set(scope)] : modulePaths(scope))
    .flatMap((path) => types(path))
    .sort((a, b) => a.module.localeCompare(b.module) || a.name.localeCompare(b.name));
}

export function inspect(typeId: string): SwiftDetail {
  let address: NativePointer;
  let image: Module | null;
  if (typeId.startsWith("swift:")) {
    const split = typeId.lastIndexOf(":");
    const path = decodeURIComponent(typeId.slice(6, split));
    const offset = typeId.slice(split + 1);
    image = Process.enumerateModules().find((item) => item.path === path) ?? null;
    if (!image) throw new Error("The Swift type's module is not loaded");
    if (!/^0x[0-9a-f]+$/i.test(offset) || BigInt(offset) >= BigInt(image.size)) throw new Error("Invalid Swift descriptor offset");
    address = image.base.add(offset);
  } else {
    if (!/^0x[0-9a-f]+$/i.test(typeId)) throw new Error("Invalid Swift type identifier");
    address = ptr(typeId).strip();
    image = Process.findModuleByAddress(address);
  }
  if (!image) throw new Error("The Swift type's module is no longer loaded");
  // Populate descriptors when restoring a detail tab before any list was opened.
  types(image.path);
  const value = data().types.get(address.toString());
  if (!value) throw new Error("No Swift type descriptor exists at this location");
  if (!value.fieldsLoaded) {
    value.fields = fields(value.descriptor);
    value.fieldsLoaded = true;
  }
  if (!value.methodsLoaded) {
    value.methods = methods(value.descriptor, value.generic);
    value.methodsLoaded = true;
  }
  const foundMethods = discoveredMethods(value);
  return {
    ...summary({ ...value, methods: foundMethods }),
    descriptor: value.descriptor.toString(),
    fields: value.fields,
    conformances: Array.from(value.conformances).sort(),
    methods: foundMethods,
    requirements: value.requirements,
    classOnly: value.classOnly,
  };
}

function format(value: NativePointer, type: SwiftABIType): string {
  switch (type) {
    case "int8": return ((value.toInt32() << 24) >> 24).toString();
    case "uint8": return (value.toUInt32() & 0xff).toString();
    case "int16": return ((value.toInt32() << 16) >> 16).toString();
    case "uint16": return (value.toUInt32() & 0xffff).toString();
    case "int":
    case "int32": return value.toInt32().toString();
    case "uint":
    case "uint32": return value.toUInt32().toString();
    case "int64": return int64(value.toString()).toString();
    case "uint64": return uint64(value.toString()).toString();
    case "bool": return value.isNull() ? "false" : "true";
    case "pointer": return value.toString();
  }
}

function validate(sig: SwiftHookPrototype) {
  if (!Array.isArray(sig.args) || sig.args.length > 16) throw new Error("A Swift hook supports at most 16 explicit parameters");
  const allowed = new Set<SwiftABIType>(["pointer", "int", "uint", "int8", "uint8", "int16", "uint16", "int32", "uint32", "int64", "uint64", "bool"]);
  if (sig.args.some((type) => !allowed.has(type))) throw new Error("Every Swift parameter needs a supported ABI prototype");
  if (sig.returns !== "void" && !allowed.has(sig.returns)) throw new Error("The Swift return value needs a supported ABI prototype");
}

export function hook(address: string, symbol: string, sig: SwiftHookPrototype): void {
  validate(sig);
  const target = ptr(address).strip();
  const range = Process.findRangeByAddress(target);
  if (!range?.protection.includes("x")) throw new Error("Swift method address is not executable");
  const key = target.toString();
  if (hooks.has(key)) return;
  const listener = Interceptor.attach(target, {
    onEnter(args) {
      const values = sig.args.map((type, index) => `${type}: ${format(args[index], type)}`);
      send({
        subject: "hook",
        category: "swift",
        symbol,
        dir: "enter",
        line: `${symbol}(${values.join(", ")})`,
        backtrace: bt(this.context),
        extra: { address: key, prototype: sig },
      } satisfies BaseMessage);
    },
    onLeave(retval) {
      send({
        subject: "hook",
        category: "swift",
        symbol,
        dir: "leave",
        line: sig.returns === "void" ? `${symbol} -> void` : `${symbol} -> ${sig.returns}: ${format(retval, sig.returns)}`,
        backtrace: bt(this.context),
        extra: { address: key, prototype: sig },
      } satisfies BaseMessage);
    },
  });
  hooks.set(key, listener);
}

export function unhook(address: string): void {
  const key = ptr(address).strip().toString();
  hooks.get(key)?.detach();
  hooks.delete(key);
}

export function hooked(): string[] {
  return Array.from(hooks.keys());
}
