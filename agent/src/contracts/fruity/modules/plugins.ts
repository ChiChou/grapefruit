export interface PluginInfo {
  identifier: string;
  extensionPoint: string;
  displayName: string;
  version: string;
  path: string;
  uuid: string;
}
export declare function list(): PluginInfo[];
