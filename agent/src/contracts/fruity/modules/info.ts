export interface URLScheme {
  name?: string;
  schemes?: string[];
  role?: string;
}
export interface BasicInfo {
  tmp: string;
  home: string;
  id: string;
  label: string;
  path: string;
  main: string;
  version: string;
  semVer: string;
  minOS: string;
  languages: string[];
  developmentLanguage?: string;
}
export declare function basics(): BasicInfo;
export declare function urls(): URLScheme[];
export declare function plist(): {
  xml: string;
  value: any;
};
export { processInfo, type ProcessInfo } from "../../common/info.js";
