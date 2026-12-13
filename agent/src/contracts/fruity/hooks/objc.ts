export declare function swizzle(klassName: string, sel: string): void;
export declare function batchSwizzle(klassName: string, selectors: string[]): {
  hooked: string[];
  errors: Record<string, string>;
};
export declare function batchUnswizzle(cls: string, selectors: string[]): void;
export declare function unswizzle(cls: string, sel: string): void;
/**
* List all active ObjC hooks.
*/
export declare function list(includeDisabled?: boolean): Array<{
  cls: string;
  sel: string;
  active: boolean;
}>;
export declare function enable(cls: string, sel: string, enabled: boolean): void;
