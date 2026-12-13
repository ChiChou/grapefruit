export interface View {
  id: string;
  parent?: number;
  name: string;
  resource?: string;
  text?: string;
  bounds: number[];
  visible: boolean;
}
export interface Handler {
  event: string;
  target: string;
  method: string;
  argumentTypes: string[];
  returnType: string;
}
export declare function snapshot(): Promise<{
  capturedAt: number;
  views: View[];
  truncated: boolean;
  issues: string[];
}>;
export declare function handlers(id: string): Promise<{
  items: Handler[];
  issues: string[];
}>;
