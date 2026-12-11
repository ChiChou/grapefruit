import { interfaces, invoke } from "./registry.js";
import { restore, snapshot } from "./pins.js";

import "@/common/encode-arraybuffer.js";

rpc.exports = {
  invoke,
  interfaces,
  restore,
  snapshot,
};
