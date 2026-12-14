import type { PrivacySeverity, PrivacyCategory, PrivacyMessage } from "../../../contracts/fruity/hooks/privacy/types.js";
export type * from "../../../contracts/fruity/hooks/privacy/types.js";

export const SEVERITY_MAP: Record<PrivacyCategory, PrivacySeverity> = {
  microphone: "critical",
  camera: "critical",
  safetykit: "critical",
  sensorkit: "critical",
  location: "medium",
  health: "medium",
  homekit: "medium",
  photos: "low",
  motion_sensors: "low",
  bluetooth: "low",
  wifi: "low",
  focus_status: "informative",
  game_center: "informative",
};

export function privacyMsg(
  category: PrivacyCategory,
  symbol: string,
  dir: "enter" | "leave",
  line?: string,
  backtrace?: string[],
  extra?: Record<string, unknown>,
): PrivacyMessage {
  return {
    subject: "privacy",
    category,
    severity: SEVERITY_MAP[category],
    symbol,
    dir,
    line,
    backtrace,
    extra,
  };
}
