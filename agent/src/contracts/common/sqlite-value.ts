export type Cell = {
  kind: "null" | "integer" | "real" | "text" | "blob";
  value: string;
  truncated?: boolean;
};
