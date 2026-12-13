import type { Cell } from "./sqlite-value.js";
export type { Cell } from "./sqlite-value.js";
export interface ColumnInfo {
  name: string;
  type: string;
  pk?: number;
  notNull?: boolean;
  defaultValue?: string | null;
  hidden?: number;
}
export interface ForeignKey {
  id: number;
  table: string;
  from: string;
  to: string | null;
  onUpdate: string;
  onDelete: string;
}
export interface Schema {
  name: string;
  kind: string;
  sql: string;
  columns: ColumnInfo[];
  keys: ForeignKey[];
  indexes: {
    name: string;
    sql: string | null;
  }[];
}
export interface DumpResult {
  header: ColumnInfo[];
  data: unknown[][];
}
export interface QueryResult {
  columns: string[];
  types: string[];
  data: unknown[][];
}
export interface Result {
  columns: string[];
  types: string[];
  rows: Cell[][];
  more: boolean;
  elapsed: number;
}
export interface Page extends Result {
  editable: boolean;
  offset: number;
}
export interface Edit {
  before: Cell[];
  changes: {
    column: string;
    value: Cell;
  }[];
}
export declare function schema(path: string): Schema[];
export declare function tables(path: string): string[];
export declare function page(path: string, table: string, options?: {
  offset?: number;
  limit?: number;
  sort?: string;
  desc?: boolean;
  column?: string;
  filter?: string;
}): Page;
export declare function execute(path: string, sql: string, limit?: number): Result;
export declare function commit(path: string, table: string, edits: Edit[]): {
  updated: number;
};
export declare function dump(path: string, table: string): DumpResult;
export declare function query(path: string, sql: string): QueryResult;
