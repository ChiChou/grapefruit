export * from "../../common/fs.js";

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
export declare function plist(path: string): {
  xml: string;
  value: any;
};
export declare function data(path: string): any;
export declare function preview(path: string): any;
