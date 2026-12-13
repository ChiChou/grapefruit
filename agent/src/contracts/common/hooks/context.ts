export interface BaseMessage {
  subject: string;
  category: string;
  symbol: string;
  dir: "enter" | "leave";
  line?: string;
  backtrace?: string[];
  extra?: Record<string, unknown>;
}
