export interface AndroidWebViewInfo {
  handle: string;
  url: string;
  title: string;
  settings: {
    jsEnabled: boolean;
    allowFileAccess: boolean;
    allowContentAccess: boolean;
    allowFileAccessFromFileURLs: boolean;
    allowUniversalAccessFromFileURLs: boolean;
    safeBrowsingEnabled: boolean;
    mixedContentMode: number;
    databaseEnabled: boolean;
    domStorageEnabled: boolean;
  };
  interfaces: string[];
  interfacesComplete?: boolean;
}
export declare function list(): Promise<AndroidWebViewInfo[]>;
export declare function setDebugging(handle: string, enabled: boolean): Promise<void>;
export declare function evaluate(handle: string, js: string): Promise<string>;
export declare function navigate(handle: string, url: string): Promise<void>;
