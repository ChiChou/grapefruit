export interface NativeHookSignature {
  prototype?: string;
  args: string[];
  returns: string;
}
/**
* Hook a native function by module and name.
* @param module Module path (null for global/any module lookup)
* @param name Function name
* @param sig Optional type signature for argument/return logging
*/
export declare function hook(module: string | null, name: string, sig?: NativeHookSignature): void;
/**
* Unhook a native function.
* @param module Module path (null for global lookup)
* @param name Function name
*/
export declare function unhook(module: string | null, name: string): void;
/**
* List all active native hooks with optional signatures.
*/
export declare function list(includeDisabled?: boolean): Array<{
  active: boolean;
  module: string | null;
  name: string;
  sig?: NativeHookSignature;
}>;
export declare function enable(module: string | null, name: string, enabled: boolean): void;
export declare function locations(): {
  capturedAt: number;
  items: {
    name: string;
    module: string | null;
    address: string | undefined;
  }[];
  partial: boolean;
};
