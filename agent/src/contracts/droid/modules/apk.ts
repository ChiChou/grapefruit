/** [name, size] */
export type ApkEntry = [string, number];
export interface ApkInfo {
  path: string;
  name: string;
}
/**
* List all APK files (base + splits) for the current application.
*/
export declare function list(): ApkInfo[];
/**
* List all file entries inside an APK zip (flat list, no directories).
* The frontend builds the tree from the full path names.
*/
export declare function entries(apkPath: string): ApkEntry[];
/**
* Read a single entry from an APK zip. Returns the raw bytes as an ArrayBuffer.
*/
export declare function read(apkPath: string, entryName: string): ArrayBuffer;
/**
* Get the uncompressed size of an entry inside an APK zip.
*/
export declare function size(apkPath: string, entryName: string): number;
