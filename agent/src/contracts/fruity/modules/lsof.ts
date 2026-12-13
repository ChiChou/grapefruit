export interface VnodeFD {
  fd: number;
  path: string;
  type: "vnode";
}
export interface SocketFD {
  fd: number;
  protocol: string;
  lip: string;
  lport: number;
  lsp: string;
  rip: string;
  rport: number;
  fsp: string;
  type: "socket";
}
export interface PipeFD {
  fd: number;
  type: "pipe";
}
export interface ChannelFD {
  fd: number;
  type: "channel";
}
export type FileDescriptor = VnodeFD | SocketFD | PipeFD | ChannelFD;
export declare function fds(): FileDescriptor[];
