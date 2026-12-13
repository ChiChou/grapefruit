export interface ResourceEntry {
  name: string;
  id: string;
}
export interface ResourceTree {
  [category: string]: ResourceEntry[];
}
export declare function list(): ResourceTree;
export declare function get(category: string, name: string): string;
