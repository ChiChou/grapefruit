import type { Traffic, TrafficAction } from "../../common/rn-traffic.js";
import type { RNArch, RNInstance } from "../../common/hermes.js";
import type { Method, ReactDetails } from "../../common/runtime.js";
export declare function arch(): {
  legacy: boolean;
  bridgeless: boolean;
};
export declare function list(): RNInstance[];
export declare function inspect(handle: string, architecture: RNArch): ReactDetails;
export declare function methods(className: string): Method[];
export declare function inject(handle: string, arch: RNArch, script: string): Promise<string>;
export declare function traffic(handle: string, arch: RNArch, action?: TrafficAction): Promise<Traffic>;
