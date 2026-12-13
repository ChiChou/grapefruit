export interface ApplicationInfoResult {
  packageName: string;
  label?: string;
  version?: string;
  build?: string;
  languages?: string[];
  processName: string;
  className: string | null;
  taskAffinity: string | null;
  permission: string | null;
  dataDir: string;
  deviceProtectedDataDir: string | null;
  nativeLibraryDir: string;
  publicSourceDir: string;
  sourceDir: string;
  splitPublicSourceDirs: string[] | null;
  splitSourceDirs: string[] | null;
  sharedLibraryFiles: string[] | null;
  uid: number;
  minSdkVersion: number;
  targetSdkVersion: number;
  enabled: boolean;
  flags: number;
  category: number | null;
}
export declare function info(): ApplicationInfoResult;
