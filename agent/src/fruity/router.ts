import * as dyld from "./modules/dyld.js";
import * as hierarchy from "./modules/hierarchy.js";
import * as assetcatalog from "./modules/assetcatalog.js";
import * as checksec from "./modules/checksec/index.js";
import * as classdump from "./modules/classdump.js";
import * as cookies from "./modules/cookies.js";
import * as entitlements from "./modules/entitlements.js";
import * as expression from "./modules/expression.js";
import * as resources from "./modules/resources.js";
import * as fs from "./modules/fs.js";
import * as flutter from "./modules/flutter.js";
import * as geolocation from "./modules/geolocation.js";
import * as hook from "./hooks/index.js";
import * as info from "./modules/info.js";
import * as jsc from "./modules/jsc.js";
import * as keychain from "./modules/keychain.js";
import * as lsof from "./modules/lsof.js";
import * as objc from "./hooks/objc.js";
import * as plugins from "./modules/plugins.js";
import * as rn from "./modules/rn.js";
import * as ui from "./modules/ui.js";
import * as uidevice from "./modules/uidevice.js";
import * as url from "./modules/url.js";
import * as userdefaults from "./modules/userdefaults.js";
import * as webview from "./modules/webview.js";

import * as pins from "./pins.js";

import * as il2cpp from "@/common/il2cpp.js";
import * as memory from "@/common/memory.js";
import * as native from "@/common/hooks/native.js";
import * as sqlite from "@/common/sqlite.js";
import * as symbol from "@/common/symbol.js";
import * as script from "@/common/script.js";
import * as swift from "./modules/swift.js";
import * as syslog from "@/common/syslog.js";
import * as crypto from "@/common/hooks/crypto-data.js";

if (!Process.findModuleByName("UIKit")) {
  console.warn("Not an UIKit App. Todo: disable some RPC");
}

export default {
  resources,
  dyld,
  hierarchy,
  assetcatalog,
  il2cpp,
  checksec,
  classdump,
  cookies,
  entitlements,
  expression,
  fs,
  flutter,
  geolocation,
  hook,
  info,
  jsc,
  keychain,
  lsof,
  memory,
  native,
  objc,
  plugins,
  rn,
  script,
  swift,
  sqlite,
  symbol,
  syslog,
  pins,
  crypto,
  ui,
  uidevice,
  url,
  userdefaults,
  webview,
};
