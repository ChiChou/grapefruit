import type { Common } from "../common/registry.js";

export interface RPCRoute extends Common {
  ui: typeof import("./modules/ui.js");
  activities: typeof import("./modules/activities.js");
  apk: typeof import("./modules/apk.js");
  app: typeof import("./modules/app.js");
  checksec: typeof import("./modules/checksec/index.js");
  classes: typeof import("./modules/classes.js");
  device: typeof import("./modules/device.js");
  fs: typeof import("./modules/fs.js");
  hook: typeof import("./hooks/index.js");
  keystore: typeof import("./modules/keystore.js");
  lsof: typeof import("./modules/lsof.js");
  manifest: typeof import("./modules/manifest.js");
  provider: typeof import("./modules/provider.js");
  resources: typeof import("./modules/resources.js");
  receivers: typeof import("./modules/receivers.js");
  services: typeof import("./modules/services.js");
  webview: typeof import("./modules/webview.js");
}
