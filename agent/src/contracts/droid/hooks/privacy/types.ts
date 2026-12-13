import type { BaseMessage } from "../../../common/hooks/context.js";
export type PrivacySeverity = "informative" | "low" | "medium" | "critical";
export type PrivacyCategory = "microphone" | "camera" | "location" | "health" | "photos" | "motion_sensors" | "bluetooth" | "wifi" | "game_center" | "homekit" | "activity_recognition" | "usage_stats";
export interface PrivacyMessage extends BaseMessage {
  subject: "privacy";
  severity: PrivacySeverity;
  category: PrivacyCategory;
}
