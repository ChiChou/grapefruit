export declare const start: (id: string) => void, stop: (id: string) => void;
export declare const list: () => string[];
export declare const status: () => {
  [k: string]: boolean;
};
export interface UserHook {
  active: boolean;
  type: "native";
  module?: string | null;
  name: string;
  sig?: {
    args: string[];
    returns: string;
  };
}
export declare function userHooks(): UserHook[];
