import type { BaseMessage } from "../../../common/hooks/context.js";
export type PrivacySeverity = "informative" | "low" | "medium" | "critical";
export type PrivacyCategory = "microphone" | "camera" | "location" | "health" | "photos" | "motion_sensors" | "bluetooth" | "wifi" | "focus_status" | "game_center" | "homekit" | "safetykit" | "sensorkit";
export interface PrivacyMessage extends BaseMessage {
  subject: "privacy";
  severity: PrivacySeverity;
  category: PrivacyCategory;
}
