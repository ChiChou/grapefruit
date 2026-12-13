export interface UIDeviceInfo {
  name: string;
  model: string;
  localizedModel: string;
  systemName: string;
  systemVersion: string;
  identifierForVendor: string;
  batteryLevel: number;
  batteryState: string;
  userInterfaceIdiom: string;
  isMultitaskingSupported: boolean;
}
export declare function info(): UIDeviceInfo;
