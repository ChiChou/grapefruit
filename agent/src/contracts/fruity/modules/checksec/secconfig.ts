export interface SecurityConfig {
  hardenedHeap: boolean;
  tpro: boolean;
  mte: boolean;
  scriptRestrictions: boolean;
  guardObjects: boolean;
  raw: string;
}
export declare function securityConfig(): SecurityConfig | null;
