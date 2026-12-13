export interface CryptoCaptureConfig {
  raw: boolean;
}
export declare function config(next?: Partial<CryptoCaptureConfig>): CryptoCaptureConfig;
export declare function emit(message: unknown, read: () => ArrayBuffer | null): void;
