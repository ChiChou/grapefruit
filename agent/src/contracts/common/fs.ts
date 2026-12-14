import type { Patch } from "./patch.js";

export interface Roots {
  home: string;
  bundle: string;
}
export interface Permissions {
  read: boolean;
  write: boolean;
  execute: boolean;
  mode: number | null;
}
export interface FolderContext {
  path: string;
  permissions: Permissions;
}

export interface MetaData {
  name: string;
  dir: boolean;
  protection: string | null;
  size: number | null;
  alias: boolean;
  created: Date;
  symlink: boolean;
}
export interface DirectoryListing {
  cwd: string;
  writable: boolean;
  context: FolderContext;
  list: MetaData[];
}
export interface FileAttributes {
  created: Date;
  gid: number;
  group: string;
  uid: number;
  owner: string;
  perm: number;
  protection: string;
  size: number;
  type: string;
}
export declare function roots(): Roots;
export declare function ls(path: string): DirectoryListing;
export declare function rm(path: string): boolean;
export declare function cp(src: string, dst: string): boolean;
export declare function mv(src: string, dst: string): boolean;
export declare function mkdirp(path: string): boolean;
export declare function attrs(path: string): FileAttributes;
export declare function text(path: string): string;
export declare function size(path: string): number;
export declare function range(path: string, offset: number, length: number): ArrayBuffer | null;
export declare function access(path: string): boolean;
export declare function saveText(path: string, content: string): boolean;
export declare function patch(path: string, size: number, patches: Patch[]): void;
