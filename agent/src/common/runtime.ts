export interface Method {
  name: string;
  signature: string;
}
export interface NativeModule {
  name: string;
  className: string;
  initialized: boolean | null;
}
export interface ReactDetails {
  bundle: string | null;
  engine: string | null;
  modules: NativeModule[];
  issues: string[];
}
export interface FlutterEngine {
  id: string;
  className: string;
  isolate: string | null;
  running: boolean | null;
  view: string | null;
  plugins: { name: string; className: string | null }[];
}
export interface FlutterChannel {
  id: string;
  name: string;
  type: "method" | "message" | "event";
  codec: string | null;
  messenger: string | null;
}
export interface FlutterDetails {
  engines: FlutterEngine[];
  channels: FlutterChannel[];
  libraries: { name: string; path: string; base: string; size: number }[];
  issues: string[];
}

export function libraries(pattern: RegExp) {
  return Process.enumerateModules()
    .filter((module) => pattern.test(module.name))
    .map(({ name, path, base, size }) => ({
      name,
      path,
      base: base.toString(),
      size,
    }));
}
