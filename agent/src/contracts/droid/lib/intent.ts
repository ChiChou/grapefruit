export interface IntentOptions {
  action?: string;
  component?: string;
  data?: string;
  categories?: string[];
  extras?: Record<string, string | number | boolean>;
  flags?: number;
  mimeType?: string;
}
