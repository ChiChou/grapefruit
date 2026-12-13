export interface ProviderEntry {
  name: string;
  authority: string;
  exported: boolean;
  readPermission: string | null;
  writePermission: string | null;
  grantUriPermissions: boolean;
}
export declare function list(): ProviderEntry[];
export interface QueryResult {
  columns: string[];
  rows: (string | number | null)[][];
}
export interface ContentValues {
  [key: string]: {
    type: "string";
    value: string;
  } | {
    type: "integer";
    value: number;
  } | {
    type: "long";
    value: number;
  } | {
    type: "float";
    value: number;
  } | {
    type: "double";
    value: number;
  } | {
    type: "boolean";
    value: boolean;
  } | {
    type: "short";
    value: number;
  };
}
export interface QueryOptions {
  projection?: string[];
  selection?: string;
  selectionArgs?: string[];
  sortOrder?: string;
}
export declare function query(uri: string, options?: QueryOptions): QueryResult;
export declare function insert(uri: string, values: ContentValues): string | null;
export declare function update(uri: string, values: ContentValues, selection?: string, selectionArgs?: string[]): number;
export declare function del(uri: string, selection?: string, selectionArgs?: string[]): number;
