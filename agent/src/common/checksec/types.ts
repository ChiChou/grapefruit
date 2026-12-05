export interface Symbol { name: string; local?: boolean }
export interface Region { name: string; permissions: string }
export interface Facts {
  format: "ELF" | "Mach-O";
  source: "file" | "memory";
  arch: string;
  fileType: string;
  flags?: number;
  subtype?: number;
  imports?: Symbol[];
  symbols?: Symbol[];
  exports?: Symbol[];
  sections?: string[];
  segments?: Region[];
  dynamic?: { tag: string; value: number; path?: string }[];
  commands?: { type: string; path?: string; cryptId?: number }[];
  properties?: { ibt?: boolean; shstk?: boolean; pac?: boolean; bti?: boolean };
  stripped?: boolean;
  errors?: string[];
}
export interface Evidence { strategy: string; description: string; confidence: string }
export interface Check {
  id: string;
  name: string;
  category: string;
  polarity: "positive" | "negative" | "info";
  detected?: boolean;
  value: string;
  status: "pass" | "fail" | "informational" | "unknown" | "not_applicable";
  evidence: Evidence[];
}
export interface Result { arch: string; file_type: string; source: Facts["source"]; checks: Check[]; errors: string[] }
export interface Report { slices: Result[] }
