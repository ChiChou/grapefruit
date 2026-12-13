export declare enum FDType {
  TCP = "tcp",
  TCP6 = "tcp6",
  UDP = "udp",
  UDP6 = "udp6",
  FILE = "file"
}
export interface TcpEntry {
  fd: number | null;
  type: FDType.TCP | FDType.TCP6;
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  state: string;
  inode: number;
}
export interface UdpEntry {
  fd: number | null;
  type: FDType.UDP | FDType.UDP6;
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  inode: number;
}
export interface FileEntry {
  fd: number;
  type: FDType.FILE;
  path: string;
}
export type FileDescriptor = TcpEntry | UdpEntry | FileEntry;
export declare function fds(): FileDescriptor[];
