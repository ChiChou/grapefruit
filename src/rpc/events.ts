import type { Call } from "./contract.ts";
import type { BaseMessage as BaseHookMessage } from "@agent/common/hooks/context";
import type { JNIEvent } from "@agent/droid/hooks/jni";

interface NSURLEventBase {
  requestId: string;
  timestamp: number;
}

interface RequestWillBeSentEvent extends NSURLEventBase {
  event: "requestWillBeSent";
  request: {
    method: string;
    url: string;
    headers: Record<string, string>;
    body?: string;
  };
  redirectResponse?: {
    url?: string;
    mimeType?: string;
    expectedContentLength: number;
    statusCode?: number;
    headers?: Record<string, string>;
  };
}

interface ResponseReceivedEvent extends NSURLEventBase {
  event: "responseReceived";
  response: {
    url?: string;
    mimeType?: string;
    expectedContentLength: number;
    statusCode?: number;
    headers?: Record<string, string>;
  };
}

interface DataReceivedEvent extends NSURLEventBase {
  event: "dataReceived";
  dataLength: string;
}

interface LoadingFinishedEvent extends NSURLEventBase {
  event: "loadingFinished";
  hasBody?: boolean;
}

interface LoadingFailedEvent extends NSURLEventBase {
  event: "loadingFailed";
  error: string;
}

interface MechanismEvent extends NSURLEventBase {
  event: "mechanism";
  mechanism: string;
}

interface WebSocketMessageEvent extends NSURLEventBase {
  event: "webSocketSend" | "webSocketReceive";
  messageType: "data" | "string";
  dataLength?: number;
  message?: string;
  error?: string;
}

export type NSURLEvent =
  | RequestWillBeSentEvent
  | ResponseReceivedEvent
  | DataReceivedEvent
  | LoadingFinishedEvent
  | LoadingFailedEvent
  | MechanismEvent
  | WebSocketMessageEvent;

import type { XPCNode, XPCNodeType } from "@agent/fruity/hooks/xpc";
export type { XPCNode, XPCNodeType };

export interface NSXPCMessage {
  type: "nsxpc";
  sel: string;
  args: string[];
  description: string;
}

export function isNSXPCMessage(
  msg: XPCNode | NSXPCMessage,
): msg is NSXPCMessage {
  return (msg as NSXPCMessage).type === "nsxpc";
}

export interface XPCSocketEvent {
  event: "received" | "sent";
  dir: "<" | ">";
  name?: string;
  peer?: number;
  message: XPCNode | NSXPCMessage;
  backtrace?: string[];
}

interface HttpEventBase {
  requestId: string;
  timestamp: number;
}

interface HttpCallStartEvent extends HttpEventBase {
  type: "callStart";
  request: {
    url: string;
    method: string;
    headers: Record<string, string>;
    body?: string;
    bodyLength?: number;
  };
  backtrace?: string[];
}

interface HttpResponseHeadersEvent extends HttpEventBase {
  type: "responseHeaders";
  response: {
    url?: string;
    statusCode: number;
    statusMessage?: string;
    headers: Record<string, string>;
    contentType?: string;
    contentLength?: number;
  };
}

interface HttpResponseBodyEvent extends HttpEventBase {
  type: "responseBody";
  body?: string;
  bodyLength?: number;
  hasBody?: boolean;
}

interface HttpResponseBodyChunkEvent extends HttpEventBase {
  type: "responseBodyChunk";
  bytesRead?: number;
  charsRead?: number;
  encoding?: string;
}

interface HttpResponseBodyEndEvent extends HttpEventBase {
  type: "responseBodyEnd";
  hasBody?: boolean;
}

interface HttpCallEndEvent extends HttpEventBase {
  type: "callEnd";
  hasBody?: boolean;
}

interface HttpCallFailedEvent extends HttpEventBase {
  type: "callFailed";
  error?: string;
}

interface HttpWsOpenEvent extends HttpEventBase {
  type: "wsOpen";
  url?: string;
  protocol?: string | null;
}

interface HttpWsMessageEvent extends HttpEventBase {
  type: "wsMessage";
  direction: "send" | "receive";
  messageType: "text" | "binary";
  message?: string;
  dataLength?: number;
}

interface HttpWsCloseEvent extends HttpEventBase {
  type: "wsClose";
  code?: number;
  reason?: string;
  direction?: "send" | "receive";
}

interface HttpWsFailureEvent extends HttpEventBase {
  type: "wsFailure";
  error?: string;
}

export type HttpEvent =
  | HttpCallStartEvent
  | HttpResponseHeadersEvent
  | HttpResponseBodyEvent
  | HttpResponseBodyChunkEvent
  | HttpResponseBodyEndEvent
  | HttpCallEndEvent
  | HttpCallFailedEvent
  | HttpWsOpenEvent
  | HttpWsMessageEvent
  | HttpWsCloseEvent
  | HttpWsFailureEvent;

export interface MemoryScanEvent {
  event: "match" | "progress" | "done";
  address?: string;
  size?: number;
  current?: number;
  total?: number;
  count?: number;
}

export interface ServerToClientEvents {
  call: Call;
  detached: (reason: string) => void;
  privacy: (msg: PrivacyInput) => void;
  ready: (pid: number, protocol?: string) => void;
  lifecycle: (event: "inactive" | "active" | "foreground" | "background") => void;
  denied: () => void;
  log: (level: string, text: string) => void;
  syslog: (text: string) => void;
  invalid: () => void;
  hook: (message: BaseHookMessage) => void;
  flutter: (event: FlutterEvent) => void;
  crypto: (message: BaseHookMessage, data?: ArrayBuffer) => void;
  nsurl: (event: NSURLEvent) => void;
  droidHttp: (event: HttpEvent) => void;
  xpc: (event: XPCSocketEvent) => void;
  jni: (event: JNIEvent) => void;
  hermes: (event: { url: string; hash: string; size: number }) => void;
  memoryScan: (event: MemoryScanEvent, data?: ArrayBuffer) => void;
  fatal: (detail: unknown) => void;
}

export interface ClientToServerEvents {
  call: Call;
  rpc: (
    mod: string,
    method: string,
    args: unknown[],
    ack: (err: string | null, result: unknown) => void,
  ) => void;
  eval: (
    source: string,
    name: string,
    ack: (err: string | null, result: unknown) => void,
  ) => void;
  clearLog: (
    type: "syslog" | "agent",
    ack: (err: string | null, result: unknown) => void,
  ) => void;
}

export interface PrivacyInput {
  category: string;
  severity: string;
  symbol: string;
  dir: string;
  line?: string;
  extra?: Record<string, unknown>;
  backtrace?: string[];
}

export interface FlutterEvent {
  type: "method" | "event" | "message";
  dir: "native" | "dart";
  channel: string;
  method?: string;
  args?: unknown;
  result?: unknown;
}
