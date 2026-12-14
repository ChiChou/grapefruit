import type { PrivacySeverity, PrivacyCategory, PrivacyMessage } from "../../../contracts/droid/hooks/privacy/types.js";
export type * from "../../../contracts/droid/hooks/privacy/types.js";

export const SEVERITY_MAP: Record<PrivacyCategory, PrivacySeverity> = {
  microphone: "critical",
  camera: "critical",
  location: "medium",
  health: "medium",
  usage_stats: "medium",
  activity_recognition: "medium",
  homekit: "medium",
  photos: "low",
  motion_sensors: "low",
  bluetooth: "low",
  wifi: "low",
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
