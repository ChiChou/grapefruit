export type Family = "predicate" | "expression";
export type Detail = "compact" | "standard" | "deep";
export type NodeKind = Family | "value" | "reference";
export interface Node {
  id: number;
  edge: string;
  kind: NodeKind;
  type: string;
  label: string;
  detail?: string;
  behavior?: "key-path" | "function" | "block";
  children: Node[];
  omitted?: number;
}
export interface Tree {
  source: string;
  family: Family;
  root: Node;
  nodes: number;
  truncated: boolean;
  limits: {
    depth: number;
    nodes: number;
    children: number;
    text: number;
  };
}
export declare const internal: () => boolean;
export declare function parse(source: string, family: Family, detail?: Detail): Tree;
