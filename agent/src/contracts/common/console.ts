export interface Value {
  type: string;
  description: string;
  id?: string;
  truncated?: boolean;
}
export interface Property {
  name: string;
  key: string;
  symbol: boolean;
  value?: Value;
  getter?: boolean;
  setter?: boolean;
  enumerable: boolean;
}
export interface Properties {
  items: Property[];
  total: number;
  next?: number;
  prototype?: Value;
}
export interface Bytes {
  items: number[];
  total: number;
  offset: number;
  next?: number;
}
export interface Completion {
  items: string[];
  prefix: string;
}
