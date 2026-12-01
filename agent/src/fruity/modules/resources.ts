import { discover } from "@/common/resources.js";
import { roots } from "./fs.js";

export function list() {
  const { bundle, home } = roots();
  return discover(bundle, home);
}
