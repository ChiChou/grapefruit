export declare function capture(): {
  capturedAt: number;
  base: string;
  size: number;
  images: {
    path: string;
    loaded: boolean;
    address?: string;
    size?: number;
  }[];
  total: number;
  mappings: {
    address: string;
    size: number;
    protection: string;
    file: string | undefined;
  }[];
  partial: boolean;
  issues: string[];
};
export declare function inspect(path: string): {
  path: string;
  capturedAt: number;
  segments: {
    name: string;
    address: string;
    size: number;
    protection: string;
  }[];
  sections: {
    name: string;
    segment: string | undefined;
    address: string;
    size: number;
    protection: string;
  }[];
  partial: boolean;
  issues: string[];
};
export declare function symbols(path: string, filter?: string): {
  capturedAt: number;
  available: boolean;
  items: {
    name: string;
    value: string;
    address?: string;
  }[];
  total: number;
  partial: boolean;
  issues: string[];
};
