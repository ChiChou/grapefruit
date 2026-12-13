import type { Patch } from "../../common/patch.js";
export interface KeyChainItem {
  clazz?: string;
  creation?: Date;
  modification?: Date;
  description?: string;
  comment?: string;
  creator?: string;
  type?: string;
  scriptCode?: number;
  alias?: boolean;
  invisible?: boolean;
  negative?: boolean;
  customIcon?: boolean;
  entitlementGroup?: string;
  generic?: string;
  service?: string;
  account?: string;
  label?: string;
  data?: string;
  raw?: string;
  persistentRef?: string;
  acl?: string;
  prot?: string;
}
export declare function remove(persistentRef: string): void;
export declare function patch(persistentRef: string, clazz: string, size: number, patches: Patch[]): void;
export declare function list(withBiometricId?: boolean): KeyChainItem[];
