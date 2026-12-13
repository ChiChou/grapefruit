declare const WebViewKinds: readonly ["UI", "WK"];
type Kind = (typeof WebViewKinds)[number];
export interface WebViewInfo {
  handle: string;
  kind: Kind;
  title?: string;
  url?: string;
}
export interface WKWebViewInfo extends WebViewInfo {
  js: boolean;
  contentJs?: boolean;
  fileURLAccess?: boolean;
  universalFileAccess?: boolean;
  secure?: boolean;
  jsAutoOpenWindow: boolean;
  inspectable?: boolean;
}
export type UIWebViewInfo = WebViewInfo;
export declare function listWK(): Promise<WKWebViewInfo[]>;
export declare function listUI(): Promise<UIWebViewInfo[]>;
export declare function evaluate(kind: Kind, handle: string, js: string): Promise<unknown>;
export declare function navigate(kind: Kind, handle: string, url: string): Promise<void>;
export declare function setInspectable(handle: string, enabled: boolean): Promise<void>;
