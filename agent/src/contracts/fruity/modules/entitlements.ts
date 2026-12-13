export interface Entitlements {
  [key: string]: string | boolean | number | string[];
}
export declare function plist(path?: string): {
  xml: string;
  value: any;
};
