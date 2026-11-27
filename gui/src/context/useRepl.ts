import { createContext, useContext } from "react";

export interface ReplContextType {
  content: string;
  setContent: (content: string) => void;
  appendCode: (code: string) => void;
  run: (code: string) => void;
  consumeRun: (id: number) => void;
  save: () => void;
  dirty: boolean;
  focusRequest: number;
  runRequest?: { id: number; code: string };
}

const defaultContext: ReplContextType = {
  content: "",
  setContent: () => {},
  appendCode: () => {},
  run: () => {},
  consumeRun: () => {},
  save: () => {},
  dirty: false,
  focusRequest: 0,
};

export const ReplContext = createContext<ReplContextType>(defaultContext);

export const useRepl = () => useContext(ReplContext);
