import type { Common } from "../common/registry.js";

export interface RPCRoute extends Common {
  dyld: typeof import("./modules/dyld.js");
  hierarchy: typeof import("./modules/hierarchy.js");
  assetcatalog: typeof import("./modules/assetcatalog.js");
  checksec: typeof import("./modules/checksec/index.js");
  classdump: typeof import("./modules/classdump.js");
  cookies: typeof import("./modules/cookies.js");
  entitlements: typeof import("./modules/entitlements.js");
  expression: typeof import("./modules/expression.js");
  resources: typeof import("./modules/resources.js");
  fs: typeof import("./modules/fs.js");
  geolocation: typeof import("./modules/geolocation.js");
  hook: typeof import("./hooks/index.js");
  info: typeof import("./modules/info.js");
  jsc: typeof import("./modules/jsc.js");
  keychain: typeof import("./modules/keychain.js");
  lsof: typeof import("./modules/lsof.js");
  objc: typeof import("./hooks/objc.js");
  plugins: typeof import("./modules/plugins.js");
  ui: typeof import("./modules/ui.js");
  uidevice: typeof import("./modules/uidevice.js");
  url: typeof import("./modules/url.js");
  userdefaults: typeof import("./modules/userdefaults.js");
  webview: typeof import("./modules/webview.js");
  swift: typeof import("./modules/swift.js");
}
