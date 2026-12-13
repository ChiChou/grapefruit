export interface KeystoreAlias {
  alias: string;
  algorithm: string | null;
  entryType: string;
}
export interface CertificateInfo {
  subject: string;
  issuer: string;
  serial: string;
  notBefore: string;
  notAfter: string;
  sigAlgName: string;
  type: string;
  pem: string;
}
export interface KeyInfo {
  alias: string;
  algorithm: string;
  keySize: number;
  blockModes: string[];
  digests: string[];
  encryptionPaddings: string[];
  signaturePaddings: string[];
  purposes: number;
  origin: number;
  isInsideSecureHardware: boolean;
  isUserAuthenticationRequired: boolean;
  userAuthenticationValidityDurationSeconds: number;
  isInvalidatedByBiometricEnrollment: boolean;
  isTrustedUserPresenceRequired: boolean | null;
  isUserConfirmationRequired: boolean | null;
  isUserAuthenticationRequirementEnforcedBySecureHardware: boolean;
  isUserAuthenticationValidWhileOnBody: boolean;
  keyValidityStart: string | null;
  keyValidityForOriginationEnd: string | null;
  keyValidityForConsumptionEnd: string | null;
}
export declare function aliases(): KeystoreAlias[];
export declare function info(alias: string): KeyInfo | null;
export declare function cert(alias: string): CertificateInfo[];
