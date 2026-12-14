import type { ClassNode } from "../../common/hierarchy.js";
export declare function inspect(name: string, protocols?: boolean): {
  node: ClassNode;
  partial: boolean;
};
export { capture, methods } from "../../common/hierarchy.js";
