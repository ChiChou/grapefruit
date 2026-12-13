export interface DeviceInfo {
  model: string;
  brand: string;
  manufacturer: string;
  product: string;
  device: string;
  board: string;
  hardware: string;
  display: string;
  fingerprint: string;
  sdk: number;
  release: string;
  codename: string;
  incremental: string;
  security: string;
  abi: string;
}
export declare function info(): DeviceInfo;
export declare function properties(): Record<string, string>;
