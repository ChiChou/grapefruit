import ObjC from "frida-objc-bridge";
import type { Ivar } from "../../contracts/fruity/bridge/runtime.js";
export type { Ivar };

type Ptr = NativePointerValue;
type Fn<
  R extends NativeFunctionReturnValue,
  A extends NativeFunctionArgumentValue[] | [],
> = NativeFunction<R, A>;

interface ObjCApi {
  // libsystem_malloc
  free: Fn<void, [Ptr]>;

  // libobjc - message sending
  objc_msgSend: NativePointer;
  objc_msgSend_stret?: NativePointer;
  objc_msgSend_fpret?: NativePointer;
  objc_msgSendSuper: NativePointer;
  objc_msgSendSuper_stret?: NativePointer;
  objc_msgSendSuper_fpret?: NativePointer;

  // libobjc - class management
  objc_getClassList: Fn<number, [Ptr, number]>;
  objc_lookUpClass: Fn<NativePointer, [Ptr]>;
  objc_allocateClassPair: Fn<NativePointer, [Ptr, Ptr, Ptr]>;
  objc_disposeClassPair: Fn<void, [Ptr]>;
  objc_registerClassPair: Fn<void, [Ptr]>;

  // libobjc - class introspection
  class_isMetaClass: Fn<number, [Ptr]>;
  class_getName: Fn<NativePointer, [Ptr]>;
  class_getImageName: Fn<NativePointer, [Ptr]>;
  class_getSuperclass: Fn<NativePointer, [Ptr]>;
  class_getInstanceSize: Fn<NativePointer, [Ptr]>;
  class_copyProtocolList: Fn<NativePointer, [Ptr, Ptr]>;
  class_copyMethodList: Fn<NativePointer, [Ptr, Ptr]>;
  class_copyIvarList: Fn<NativePointer, [Ptr, Ptr]>;
  class_getClassMethod: Fn<NativePointer, [Ptr, Ptr]>;
  class_getInstanceMethod: Fn<NativePointer, [Ptr, Ptr]>;
  class_addProtocol: Fn<number, [Ptr, Ptr]>;
  class_addMethod: Fn<number, [Ptr, Ptr, Ptr, Ptr]>;

  // libobjc - protocol
  objc_getProtocol: Fn<NativePointer, [Ptr]>;
  objc_copyProtocolList: Fn<NativePointer, [Ptr]>;
  objc_allocateProtocol: Fn<NativePointer, [Ptr]>;
  objc_registerProtocol: Fn<void, [Ptr]>;
  protocol_getName: Fn<NativePointer, [Ptr]>;
  protocol_copyMethodDescriptionList: Fn<NativePointer, [Ptr, number, number, Ptr]>;
  protocol_copyPropertyList: Fn<NativePointer, [Ptr, Ptr]>;
  protocol_copyProtocolList: Fn<NativePointer, [Ptr, Ptr]>;
  protocol_addProtocol: Fn<void, [Ptr, Ptr]>;
  protocol_addMethodDescription: Fn<void, [Ptr, Ptr, Ptr, Ptr, Ptr]>;

  // libobjc - ivar
  ivar_getName: Fn<NativePointer, [Ptr]>;
  ivar_getTypeEncoding: Fn<NativePointer, [Ptr]>;
  ivar_getOffset: Fn<NativePointer, [Ptr]>;

  // libobjc - object
  object_isClass?: Fn<number, [Ptr]>;
  object_getClass: Fn<NativePointer, [Ptr]>;
  object_getClassName: Fn<NativePointer, [Ptr]>;

  // libobjc - method
  method_getName: Fn<NativePointer, [Ptr]>;
  method_getTypeEncoding: Fn<NativePointer, [Ptr]>;
  method_getImplementation: Fn<NativePointer, [Ptr]>;
  method_setImplementation: Fn<NativePointer, [Ptr, Ptr]>;

  // libobjc - property
  property_getName: Fn<NativePointer, [Ptr]>;
  property_copyAttributeList: Fn<NativePointer, [Ptr, Ptr]>;

  // libobjc - selector
  sel_getName: Fn<NativePointer, [Ptr]>;
  sel_registerName: Fn<NativePointer, [Ptr]>;
}

export const api = ObjC.api as unknown as ObjCApi;

function libobjcFn<R extends NativeFunctionReturnValue, A extends NativeFunctionArgumentValue[] | []>(
  name: string,
  ret: NativeFunctionReturnType,
  args: NativeFunctionArgumentType[],
) {
  return new NativeFunction(
    Process.getModuleByName("libobjc.A.dylib").getExportByName(name)!,
    ret,
    args,
  ) as unknown as Fn<R, A>;
}

let extras: {
  class_copyPropertyList: Fn<NativePointer, [Ptr, Ptr]>;
  property_copyAttributeValue: Fn<NativePointer, [Ptr, Ptr]>;
  _protocol_getMethodTypeEncoding: Fn<NativePointer, [Ptr, Ptr, number, number]>;
};

function extraApi() {
  if (extras) return extras;
  return (extras = {
    class_copyPropertyList: libobjcFn("class_copyPropertyList", "pointer", [
      "pointer",
      "pointer",
    ]),
    property_copyAttributeValue: libobjcFn(
      "property_copyAttributeValue",
      "pointer",
      ["pointer", "pointer"],
    ),
    _protocol_getMethodTypeEncoding: libobjcFn(
      "_protocol_getMethodTypeEncoding",
      "pointer",
      ["pointer", "pointer", "bool", "bool"],
    ),
  });
}

export interface ObjCMethod {
  name: string;
  imp: string;
  types: string;
}

export function resolveMethod(clazz: ObjC.Object, sel: string): ObjCMethod {
  const isClassMethod = sel.startsWith("+ ");
  const selName = sel.substring(2);
  const selPtr = api.sel_registerName(Memory.allocUtf8String(selName));
  const target = isClassMethod
    ? api.object_getClass(clazz.handle)
    : clazz.handle;
  const methodHandle = api.class_getInstanceMethod(target, selPtr);
  const impl = api.method_getImplementation(methodHandle).toString();
  const types = api
    .method_getTypeEncoding(methodHandle)
    .readUtf8String() as string;
  return { name: sel, imp: impl, types };
}

export function copySuperClasses(clazz: ObjC.Object): string[] {
  const proto = [];
  for (let cur = clazz.$superClass; cur; cur = cur.$superClass)
    proto.unshift(cur.$className);
  return proto;
}

export function copyIvars(clazz: ObjC.Object): Ivar[] {
  const { pointerSize } = Process;
  const numIvarsBuf = Memory.alloc(pointerSize);
  const ivarHandles = api.class_copyIvarList(clazz.handle, numIvarsBuf);
  const result: Ivar[] = [];

  if (ivarHandles.isNull()) return result;

  try {
    const numIvars = numIvarsBuf.readUInt();
    for (let i = 0; i < numIvars; i++) {
      const handle = ivarHandles.add(i * pointerSize).readPointer();
      const name = api.ivar_getName(handle).readUtf8String() as string;
      const offset = api.ivar_getOffset(handle).toInt32();
      const type = api.ivar_getTypeEncoding(handle).readUtf8String() as string;

      result.push({
        name,
        offset,
        type,
      });
    }
  } finally {
    api.free(ivarHandles);
  }

  return result;
}

/**
 * Get extended type encoding for a protocol method (includes class names like @"NSString").
 * Returns null if the method is not found in the protocol.
 */
export function getProtocolMethodExtendedTypes(
  protoHandle: NativePointer,
  selector: string,
  isRequired: boolean,
  isInstance: boolean,
): string | null {
  const { _protocol_getMethodTypeEncoding } = extraApi();
  const sel = ObjC.selector(selector);
  const p = _protocol_getMethodTypeEncoding(
    protoHandle,
    sel,
    isRequired ? 1 : 0,
    isInstance ? 1 : 0,
  );
  if (!p.isNull()) {
    const s = p.readUtf8String();
    if (s) return s;
  }
  return null;
}

export function copyProtocols(clazz: ObjC.Object): string[] {
  const { pointerSize } = Process;
  const countBuf = Memory.alloc(pointerSize);
  const list = api.class_copyProtocolList(clazz.handle, countBuf);
  const result: string[] = [];

  if (list.isNull()) return result;

  try {
    const count = countBuf.readUInt();
    for (let i = 0; i < count; i++) {
      const handle = list.add(i * pointerSize).readPointer();
      const name = api.protocol_getName(handle).readUtf8String() as string;
      result.push(name);
    }
  } finally {
    api.free(list);
  }

  return result;
}

const PROPERTY_ATTRS = "TRC&WNOD" as const;
export type Property = Record<(typeof PROPERTY_ATTRS)[number], string>;

export function copyProperties(clazz: ObjC.Object): Record<string, Property> {
  const { class_copyPropertyList, property_copyAttributeValue } = extraApi();
  const result: Record<string, Property> = {};

  const nPropsBuf = Memory.alloc(Process.pointerSize);
  const props = class_copyPropertyList(clazz.handle, nPropsBuf);
  const nProps = nPropsBuf.readUInt();

  if (props.isNull()) return result;

  const keys: Record<string, NativePointerValue> = {};
  for (const c of PROPERTY_ATTRS) {
    keys[c] = Memory.allocUtf8String(c);
  }

  try {
    for (let i = 0; i < nProps; i++) {
      const handle = props.add(i * Process.pointerSize).readPointer();
      const namePtr = api.property_getName(handle);
      if (namePtr.isNull()) continue;
      const name = namePtr.readUtf8String() as string;
      const attrs: Record<string, string> = {};

      for (const [key, keyStr] of Object.entries(keys)) {
        const v = property_copyAttributeValue(handle, keyStr);
        if (v.isNull()) continue;
        attrs[key] = v.readUtf8String() as string;
      }

      result[name] = attrs;
    }
  } finally {
    api.free(props);
  }

  return result;
}
