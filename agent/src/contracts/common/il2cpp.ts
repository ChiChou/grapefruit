export interface Il2CppAssemblyInfo {
  name: string;
  classCount: number;
}
export interface Il2CppClassInfo {
  name: string;
  fullName: string;
  namespace: string | undefined;
  assemblyName: string;
  isAbstract: boolean;
  isEnum: boolean;
  isInterface: boolean;
  isStruct: boolean;
  isValueType: boolean;
  isGeneric: boolean;
  instanceSize: number;
}
export interface Il2CppFieldInfo {
  name: string;
  typeName: string;
  offset: number;
  isStatic: boolean;
  isLiteral: boolean;
  modifier: string | undefined;
}
export interface Il2CppMethodInfo {
  name: string;
  returnType: string;
  parameters: {
    name: string;
    typeName: string;
  }[];
  rva: string;
  address: string;
  isStatic: boolean;
  isGeneric: boolean;
  modifier: string | undefined;
}
export interface Il2CppClassDetail {
  info: Il2CppClassInfo;
  parent: string | null;
  interfaces: string[];
  nestedClasses: string[];
  fields: Il2CppFieldInfo[];
  methods: Il2CppMethodInfo[];
}
export interface Il2CppGCStats {
  heapSize: string;
  usedHeapSize: string;
  isEnabled: boolean;
  isIncremental: boolean;
}
export interface Il2CppRuntimeInfo {
  unityVersion: string;
  moduleName: string;
  moduleBase: string;
  moduleSize: number;
  appIdentifier: string;
  appVersion: string;
  appDataPath: string | null;
  assemblyCount: number;
  gc: Il2CppGCStats;
}
export declare function configure(version: string): void;
/** Check if IL2CPP is available in the current process */
export declare function available(): boolean;
/** Get IL2CPP runtime info */
export declare function info(): Promise<Il2CppRuntimeInfo>;
/** List all assemblies */
export declare function assemblies(): Promise<Il2CppAssemblyInfo[]>;
/** List classes in an assembly */
export declare function classes(assemblyName: string): Promise<string[]>;
/** Search classes across all assemblies */
export declare function searchClasses(query: string): Promise<{
  assemblyName: string;
  fullName: string;
}[]>;
/** Get class detail */
export declare function classDetail(assemblyName: string, fullName: string): Promise<Il2CppClassDetail>;
/** Dump class as C# source */
export declare function classDump(assemblyName: string, fullName: string): Promise<string>;
/** Get GC stats */
export declare function gcStats(): Promise<Il2CppGCStats>;
/** Force GC collection */
export declare function gcCollect(generation: number): Promise<void>;
/** Enable/disable GC */
export declare function gcToggle(enabled: boolean): Promise<void>;
export interface FieldValue {
  name: string;
  type: string;
  value: string | null;
  error?: string;
}
export declare function statics(assemblyName: string, fullName: string): Promise<FieldValue[]>;
export declare function instances(assemblyName: string, fullName: string, limit?: number): Promise<{
  objects: {
    address: string;
    className: string;
  }[];
  total: number;
  truncated: boolean;
  capturedAt: number;
}>;
