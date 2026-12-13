export interface ClassNode {
  id: string;
  name: string;
  kind: "class" | "interface" | "protocol";
  owner: string;
  parent?: string;
  contracts: string[];
}
export interface Hierarchy {
  capturedAt: number;
  nodes: ClassNode[];
  matches: string[];
  partial: boolean;
  issues: string[];
}
export interface ClassMethod {
  name: string;
  signature: string;
  overrides: boolean;
  address?: string;
}
