import type { Patch } from "../../common/patch.js";
/**
* A default object must be a property list—that is, an instance of (or for collections,
* a combination of instances of) NSData, NSString, NSNumber, NSDate, NSArray, or NSDictionary.
* If you want to store any other type of object, you should typically archive it to create an instance of NSData.
*
* https://developer.apple.com/documentation/foundation/nsuserdefaults
*/
type UserDefaultsType = "data" | "string" | "number" | "date" | "array" | "dict";
export interface UserDefaultsEntry {
  type: UserDefaultsType;
  readable: string;
  raw?: string;
  value: any;
}
export interface UserDefaultsDict {
  [key: string]: UserDefaultsEntry;
}
export declare function enumerate(): UserDefaultsDict;
export declare function update(key: string, value: string | number, expected?: Pick<UserDefaultsEntry, "type" | "readable">): void;
export declare function remove(key: string): void;
export declare function patch(key: string, size: number, patches: Patch[]): void;
