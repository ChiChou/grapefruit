export interface HBCInfo {
  version: number;
  sourceHash: string;
  fileLength: number;
  globalCodeIndex: number;
  functionCount: number;
  stringCount: number;
  identifierCount: number;
  overflowStringCount: number;
  regExpCount: number;
  cjsModuleCount: number;
  hasAsync: boolean;
  staticBuiltins: boolean;
}

export interface HBCFunction {
  id: number;
  name: string;
  offset: number;
  size: number;
  paramCount: number;
}

export interface HBCString {
  index: number;
  value: string;
  kind: string;
  offset?: number;
}

export interface HBCXrefs {
  strings: Record<string, number[]>;
  functions: Record<string, number[]>;
}

export interface AnalysisData {
  info: HBCInfo;
  functions: HBCFunction[];
  strings: HBCString[];
}
