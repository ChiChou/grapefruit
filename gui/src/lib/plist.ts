export type Value = string | number | boolean | null | Value[] | { [key: string]: Value };

export const limits = { xml: 4 * 1024 * 1024, values: 100000, depth: 64, text: 1024 * 1024 };

export function parse(xml: string): Value {
  if (xml.length > limits.xml) throw new Error("Plist exceeds the 4 MiB XML inspection limit.");
  if (/<!ENTITY|<!DOCTYPE[^>]*\[/i.test(xml)) throw new Error("XML entity declarations are not supported.");
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  if (doc.querySelector("parsererror")) throw new Error("Invalid plist XML.");
  if (doc.documentElement.tagName !== "plist" || doc.documentElement.children.length !== 1) throw new Error("Expected one plist root value.");
  let count = 0;
  const read = (element: Element, depth: number): Value => {
    if (++count > limits.values) throw new Error("Plist exceeds the 100,000 value inspection limit.");
    if (depth > limits.depth) throw new Error("Plist nesting exceeds 64 levels.");
    const children = element.children;
    if (element.tagName === "dict") {
      if (children.length % 2) throw new Error("Plist dictionary has an unmatched key.");
      const value: Record<string, Value> = Object.create(null);
      for (let index = 0; index < children.length; index += 2) {
        const key = children[index];
        if (key.tagName !== "key" || key.children.length) throw new Error("Invalid plist dictionary key.");
        const name = key.textContent ?? "";
        if (name.length > limits.text) throw new Error("Plist key exceeds the text inspection limit.");
        if (Object.hasOwn(value, name)) throw new Error(`Duplicate plist key: ${name.slice(0, 80)}`);
        value[name] = read(children[index + 1], depth + 1);
      }
      return value;
    }
    if (element.tagName === "array") return Array.from(children, (child) => read(child, depth + 1));
    if (children.length) throw new Error("Scalar plist values cannot contain elements.");
    const text = element.textContent ?? "";
    if (text.length > limits.text) throw new Error("Plist value exceeds the 1 MiB text inspection limit.");
    switch (element.tagName) {
      case "string": return text;
      case "true": return true;
      case "false": return false;
      case "integer": {
        if (!/^[+-]?\d+$/.test(text.trim())) throw new Error("Invalid plist integer.");
        const value = Number(text);
        return Number.isSafeInteger(value) ? value : { $integer: text.trim() };
      }
      case "real": {
        const value = Number(text);
        return text.trim() && Number.isFinite(value) ? value : { $real: text };
      }
      case "date": return { $date: text };
      case "data": {
        const data = text.replace(/\s/g, "");
        if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(data)) throw new Error("Invalid plist base64 data.");
        return { $data: data };
      }
      default: throw new Error(`Unsupported plist element: ${element.tagName}`);
    }
  };
  return read(doc.documentElement.children[0], 0);
}
