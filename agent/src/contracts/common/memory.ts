interface FileMapping { path: string; offset: number; size: number }

import type { Patch } from "./patch.js";
export declare function dump(address: string, size: number): ArrayBuffer | null;
export declare function patch(address: string, size: number, patches: Patch[]): number;
export interface Range {
  base: string;
  size: number;
  protection: string;
}
export interface Region extends Range {
  file?: {
    path: string;
    offset: number;
    size: number;
  };
  module?: string;
  modulePath?: string;
}
export declare function regions(): {
  startedAt: number;
  capturedAt: number;
  items: Region[];
  total: number;
  truncated: boolean;
};
export declare function allocedRanges(): Range[];
export declare function addressInfo(address: string): {
  module: {
    name: string;
    base: string;
    size: number;
    path: string;
  } | null;
  range: {
    base: string;
    size: number;
    protection: string;
    file: FileMapping | null;
  } | null;
};
export declare function scan(pattern: string, protections?: string[] | string, unowned?: boolean): void;
export declare function stopScan(): void;
export declare function codeInfo(address: string): {
  capturedAt: number;
  base: string;
  size: number;
  protection: string;
  module: {
    name: string;
    path: string;
    base: string;
  } | null;
  sections: {
    name: string;
    address: string;
    size: number;
  }[];
  partial: boolean;
};
export declare function references(items: {
  address: string;
  size?: number;
  data?: boolean;
}[]): {
  address: string;
  name: string | null;
  value: string | undefined;
  text: string | undefined;
}[];
