import type { Item, Location } from "./types.ts";

export interface Finding extends Item {
  category: "endpoint" | "credential";
  value: string;
  reason: string;
  source: Location;
}

export function endpoint(value: string): string | undefined {
  try {
    const url = new URL(value);
    if (!["http:", "https:", "ws:", "wss:"].includes(url.protocol) || !url.hostname) return;
    return `${url.origin}${url.pathname}`;
  } catch { return; }
}

export function matches(value: string, captured: string) {
  const key = endpoint(value);
  return !!key && key === endpoint(captured);
}

export function findings(strings: Item[]): Finding[] {
  const result: Finding[] = [];
  for (const item of strings) {
    const source: Location = { section: "strings", item: item.id };
    const urls = new Set(item.name.match(/\b(?:https?|wss?):\/\/[^\s<>"'`\\]+/gi) ?? []);
    for (const value of urls) {
      if (!endpoint(value)) continue;
      const url = new URL(value);
      const credential = !!(url.username || url.password);
      const display = credential ? `${url.protocol}//[credentials]@${url.host}${url.pathname}` : value;
      result.push({ id: `${item.id}:url:${result.length}`, name: display, address: item.address, value,
        category: "endpoint", source,
        reason: credential ? "URL contains embedded credentials; review whether they are real and used." : /^(http|ws):$/.test(url.protocol) ? "Cleartext endpoint literal; runtime use and transport policy are not established." : "Endpoint literal; presence does not establish runtime use.",
      });
    }
    if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(item.name))
      result.push({ id: `${item.id}:key`, name: "Embedded private-key marker", address: item.address, value: item.name,
        category: "credential", source, reason: "Private-key PEM marker found. Review the source to distinguish real material from a parser or test fixture." });
  }
  return result;
}

export function sameTarget(source: { device: string; platform: string; identifier?: string }, current: { device?: string; platform?: string; identifier?: string }) {
  return !!source.identifier && source.device === current.device && source.platform === current.platform && source.identifier === current.identifier;
}
