export interface AssetCatalogInfo {
  path: string;
  names: string[];
}
export interface AssetVariant {
  index: number;
  scale: number;
  width: number;
  height: number;
  isVector: boolean;
  isTemplate: boolean;
  hasSliceInfo: boolean;
  uti: string | null;
}
export interface AssetImageResult {
  png: string;
  width: number;
  height: number;
}
export interface AssetRawResult {
  filename: string;
  data: string;
}
export declare function open(path: string): AssetCatalogInfo;
export declare function variants(path: string, name: string): AssetVariant[];
export declare function image(path: string, name: string, index: number): AssetImageResult | null;
export declare function rawImage(path: string, name: string, index: number): AssetRawResult | null;
