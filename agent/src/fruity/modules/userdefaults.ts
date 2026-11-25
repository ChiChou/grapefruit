import { parse as parseNumber } from "@/common/numeric.js";
import { patch as patchData } from "@/fruity/lib/bytes.js";
import type { Patch } from "@/common/patch.js";
import ObjC from "frida-objc-bridge";
import {
  NSObject,
  NSString,
  NSData,
  NSNumber,
  NSDate,
  NSArray,
  NSDictionary,
} from "@/fruity/typings.js";

import { toJS } from "@/fruity/bridge/object.js";

/**
 * A default object must be a property list—that is, an instance of (or for collections,
 * a combination of instances of) NSData, NSString, NSNumber, NSDate, NSArray, or NSDictionary.
 * If you want to store any other type of object, you should typically archive it to create an instance of NSData.
 *
 * https://developer.apple.com/documentation/foundation/nsuserdefaults
 */

type UserDefaultsType =
  | "data"
  | "string"
  | "number"
  | "date"
  | "array"
  | "dict";
type UserDefaultsValue =
  | NSString
  | NSData
  | NSNumber
  | NSDate
  | NSArray<UserDefaultsValue>
  | NSDictionary<NSString, UserDefaultsValue>;

export interface UserDefaultsEntry {
  type: UserDefaultsType;
  readable: string;
  raw?: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  value: any;
}

export interface UserDefaultsDict {
  [key: string]: UserDefaultsEntry;
}

interface NSUserDefaults extends NSObject {
  dictionaryRepresentation(): NSDictionary<string, UserDefaultsValue>;
  objectForKey_(key: string): UserDefaultsValue;
}

function typeName(value: NSObject): UserDefaultsType {
  const mapping: { [className: string]: UserDefaultsType } = {
    NSData: "data",
    NSString: "string",
    NSNumber: "number",
    NSDate: "date",
    NSArray: "array",
    NSDictionary: "dict",
  };

  for (const [className, type] of Object.entries(mapping)) {
    if (value.isKindOfClass_(ObjC.classes[className])) return type;
  }

  throw new Error(`Unknown type: ${value}`);
}

function singleton() {
  return ObjC.classes.NSUserDefaults.standardUserDefaults() as NSUserDefaults;
}

export function enumerate() {
  const asDict = singleton().dictionaryRepresentation();
  const keys = asDict.allKeys();

  function* gen() {
    for (let i = 0; i < keys.count(); i++) {
      const key = keys.objectAtIndex_(i);
      const value = asDict.objectForKey_(key) as NSObject;

      yield [
        key.toString(),
        {
          type: typeName(value),
          readable: value.toString(),
          value: toJS(value),
          ...(value.isKindOfClass_(ObjC.classes.NSData) ? { raw: value.base64EncodedStringWithOptions_(0).toString() } : {}),
        },
      ];
    }
  }

  return Object.fromEntries(gen()) as UserDefaultsDict;
}

export function update(key: string, value: string | number, expected?: Pick<UserDefaultsEntry, "type" | "readable">) {
  const userDefaults = singleton();
  const current = userDefaults.objectForKey_(key);
  if (!current) throw new Error(`key ${key} not found`);
  if (expected && (typeName(current) !== expected.type || current.toString() !== expected.readable))
    throw new Error("Value changed since editing began. Reload before editing again.");
  if (
    current.isKindOfClass_(ObjC.classes.NSString) &&
    typeof value === "string"
  ) {
    // string literal
    userDefaults.setObject_forKey_(value, key);
  } else if (current.isKindOfClass_(ObjC.classes.NSNumber)) {
    if (typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value))
      throw new Error("Send large integers as decimal strings");
    const parsed = parseNumber(String(value), current.isKindOfClass_(ObjC.classes.__NSCFBoolean));
    const number = parsed.kind === "boolean" ? ObjC.classes.NSNumber.numberWithBool_(parsed.value)
      : parsed.kind === "real" ? ObjC.classes.NSNumber.numberWithDouble_(parsed.value)
      : parsed.kind === "unsigned" ? ObjC.classes.NSNumber.numberWithUnsignedLongLong_(uint64(parsed.value))
      : ObjC.classes.NSNumber.numberWithLongLong_(int64(parsed.value));
    userDefaults.setObject_forKey_(number, key);
  } else if (
    current.isKindOfClass_(ObjC.classes.NSDate) &&
    typeof value === "number"
  ) {
    // timestamp
    userDefaults.setObject_forKey_(
      ObjC.classes.NSDate.dateWithTimeIntervalSince1970_(value),
      key,
    );
  } else if (
    current.isKindOfClass_(ObjC.classes.NSData) &&
    typeof value === "string"
  ) {
    // base64 encoded string
    userDefaults.setObject_forKey_(
      ObjC.classes.NSData.alloc().initWithBase64EncodedString_options_(
        value,
        0,
      ),
      key,
    );
  } else {
    throw new Error(
      `Unable to update ${key} with ${value}, either type mismatch or unsupported type`,
    );
  }
}

export function remove(key: string) {
  // no need to do existence check
  singleton().removeObjectForKey_(key);
}

// @todo: shall we support value creation?

export function patch(key: string, size: number, patches: Patch[]) {
  const defaults = singleton();
  const current = defaults.objectForKey_(key);
  if (!current || !current.isKindOfClass_(ObjC.classes.NSData)) throw new Error("UserDefaults value is no longer NSData");
  defaults.setObject_forKey_(patchData(current, size, patches), key);
}
