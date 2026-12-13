import type { Patch } from "../../common/patch.js";
import type { FolderContext, Roots } from "../../common/fs.js";
export interface Item {
  type: "file" | "directory" | "symlink";
  name: string;
  path: string;
  attribute: Attributes | null;
}
export interface Attributes {
  uid: number;
  owner: string;
  size: number;
  creation: number;
  permission: number;
  gid: number;
  type?: string;
  group: string;
  modification: number;
  protection: string;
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
export declare function roots(): Roots;
export interface DirectoryListing {
  cwd: string;
  writable: boolean;
  context: FolderContext;
  list: MetaData[];
}
export declare function ls(path: string): DirectoryListing;
export declare function rm(path: string): boolean;
export declare function cp(src: string, dst: string): boolean;
export declare function mv(src: string, dst: string): boolean;
declare const NS_FILE_ATTR_KEYS: {
  readonly NSFileCreationDate: readonly ["created", Date];
  readonly NSFileGroupOwnerAccountID: readonly ["gid", 0];
  readonly NSFileGroupOwnerAccountName: readonly ["group", ""];
  readonly NSFileOwnerAccountID: readonly ["uid", 0];
  readonly NSFileOwnerAccountName: readonly ["owner", ""];
  readonly NSFilePosixPermissions: readonly ["perm", 0];
  readonly NSFileProtectionKey: readonly ["protection", ""];
  readonly NSFileSize: readonly ["size", 0];
  readonly NSFileType: readonly ["type", ""];
};
type NsFileAttrs = typeof NS_FILE_ATTR_KEYS;
type FileAttributes = {
  -readonly [K in keyof NsFileAttrs as NsFileAttrs[K][0]]: NsFileAttrs[K][1] extends number ? number : NsFileAttrs[K][1] extends string ? string : NsFileAttrs[K][1];
};
export declare function attrs(path: string): FileAttributes;
export declare function plist(path: string): {
  xml: string;
  value: any;
};
export declare function text(path: string): string;
export declare function data(path: string): any;
export declare function preview(path: string): any;
export declare function mkdirp(p: string): boolean;
export declare function size(path: string): number;
export declare function range(path: string, offset: number, length: number): ArrayBuffer | null;
export declare function access(path: string): boolean;
export declare function saveText(path: string, text: string): boolean;
export declare function patch(path: string, size: number, patches: Patch[]): void;
