import route from "./router.js";
import { createRegistry } from "@/common/registry.js";

const { invoke, interfaces } = createRegistry(route);

export { invoke, interfaces };
