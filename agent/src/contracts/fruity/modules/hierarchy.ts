import type { ClassNode, Hierarchy, ClassMethod } from "../../common/hierarchy.js";
export declare function inspect(name: string, protocols?: boolean): {
  node: ClassNode;
  partial: boolean;
};
export declare function capture(filter?: string): Hierarchy;
export declare function methods(id: string): ClassMethod[];
