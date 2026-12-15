export interface Device {
  id: string;
  type: "usb" | "local" | "remote";
  removable: boolean;
  name: string;
}

export interface Target {
  name: string;
  pid: number;
  identifier?: string;
  path?: string;
}

export interface Application extends Target {
  identifier: string;
}

export interface Process extends Target {
  user?: string;
  ppid?: number;
  started?: string;
}

export interface DeviceInfo {
  arch: string;
  os: {
    version: string;
    id: string;
    name: string;
  };
  udid: string;
  platform: string;
  name: string;
  access: string;
  interfaces?: Array<{
    type: string;
    address: string;
  }>;
}
