export type CookiePredicate = Partial<{
  name: string;
  domain: string;
  path: string;
}>;
export interface Cookie {
  version: number;
  name: string;
  value: string;
  expiresDate: Date | null;
  domain: string;
  path: string;
  isSecure: boolean;
  isHTTPOnly: boolean;
  portList: number[];
  comment?: string;
  commentURL?: string;
  isSessionOnly: boolean;
  sameSitePolicy?: string;
}
export declare function list(): Cookie[];
export declare function add(cookie: Cookie): void;
export declare function create(domain: string, name: string, value: string, expires: Date, httpOnly?: boolean, secure?: boolean): void;
export declare function update(predicate: CookiePredicate, field: "expiresDate" | "value", value: number | string): boolean;
export declare function remove(predicate: CookiePredicate): boolean;
export declare function clear(): void;
