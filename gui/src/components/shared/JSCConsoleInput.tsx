import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useSession } from "@/context/SessionContext";

const keywords = new Set(["async", "await", "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do", "else", "export", "extends", "finally", "for", "function", "if", "import", "in", "instanceof", "let", "new", "of", "return", "static", "super", "switch", "throw", "try", "typeof", "var", "void", "while", "with", "yield"]);
const literals = new Set(["false", "null", "this", "true", "undefined"]);
const token = /(\/\*[\s\S]*?\*\/|\/\/[^\n]*|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:0[xX][\da-fA-F]+|0[bB][01]+|0[oO][0-7]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)n?\b|[A-Za-z_$][\w$]*)/g;

export function JSSyntax({ code }: { code: string }) {
  const nodes: ReactNode[] = [];
  let start = 0;
  for (const match of code.matchAll(token)) {
    const index = match.index;
    if (index > start) nodes.push(code.slice(start, index));
    const value = match[0];
    const color = value.startsWith("//") || value.startsWith("/*") ? "text-muted-foreground" : value[0] === '"' || value[0] === "'" || value[0] === "`" ? "text-emerald-700 dark:text-emerald-400" : /^\d|^0[xXbBoO]/.test(value) ? "text-blue-700 dark:text-blue-300" : keywords.has(value) ? "text-fuchsia-700 dark:text-fuchsia-300" : literals.has(value) ? "text-blue-700 dark:text-blue-300" : "text-foreground";
    nodes.push(<span className={color} key={`${index}:${value}`}>{value}</span>);
    start = index + value.length;
  }
  if (start < code.length) nodes.push(code.slice(start));
  return <>{nodes}</>;
}

interface Completion { items: string[]; prefix: string }

interface InputProps {
  ariaLabel: string;
  complete?: (code: string) => Promise<Completion>;
  disabled: boolean;
  history(direction: -1 | 1): void;
  placeholder: string;
  run(): void;
  setValue(value: string): void;
  value: string;
}

export function JSConsoleInput({ ariaLabel, complete, disabled, history, placeholder, run, setValue, value }: InputProps) {
  const id = useId().replaceAll(":", "");
  const input = useRef<HTMLInputElement>(null);
  const syntax = useRef<HTMLSpanElement>(null);
  const request = useRef(0);
  const suppress = useRef(false);
  const [result, setResult] = useState<Completion>();
  const [active, setActive] = useState(0);
  const [position, setPosition] = useState({ left: 0, bottom: 0, width: 320 });
  const place = useCallback(() => {
    const rect = input.current?.getBoundingClientRect();
    if (!rect) return;
    setPosition({
      left: Math.min(rect.left, window.innerWidth - 248),
      bottom: window.innerHeight - rect.top + 4,
      width: Math.min(430, Math.max(240, rect.width / 2)),
    });
  }, []);
  const suggest = useCallback(async () => {
    const element = input.current;
    if (!complete || disabled || !element) return;
    const cursor = element.selectionStart ?? value.length;
    const code = value.slice(0, cursor);
    if (!code.trim()) {
      setResult(undefined);
      return;
    }
    const version = ++request.current;
    let next: Completion;
    try {
      next = await complete(code);
    } catch {
      if (version === request.current) setResult(undefined);
      return;
    }
    if (version !== request.current || input.current !== element) return;
    const items = [...new Set(next.items)];
    setResult(items.length ? { ...next, items } : undefined);
    setActive(0);
  }, [complete, disabled, value]);
  const choose = useCallback((index = active) => {
    const element = input.current;
    const item = result?.items[index];
    if (!element || !result || !item) return;
    const end = element.selectionStart ?? value.length;
    const start = Math.max(0, end - result.prefix.length);
    const next = value.slice(0, start) + item + value.slice(end);
    suppress.current = true;
    setValue(next);
    setResult(undefined);
    requestAnimationFrame(() => {
      element.focus();
      const cursor = start + item.length;
      element.setSelectionRange(cursor, cursor);
    });
  }, [active, result, setValue, value]);
  useEffect(() => {
    if (suppress.current) {
      suppress.current = false;
      return;
    }
    if (!value.trim() || disabled) {
      request.current++;
      setResult(undefined);
      return;
    }
    const timer = window.setTimeout(() => void suggest(), 80);
    return () => window.clearTimeout(timer);
  }, [disabled, suggest, value]);
  useLayoutEffect(() => {
    if (!result) return;
    place();
    const observer = new ResizeObserver(place);
    if (input.current) observer.observe(input.current);
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [place, result]);
  const menu = result && createPortal(<div className="fixed z-[1000] max-h-56 overflow-auto rounded-md border bg-popover p-1 text-popover-foreground shadow-xl" id={`${id}-suggestions`} role="listbox" style={position}>
    {result.items.slice(0, 50).map((item, index) => <button aria-label={`${item}, suggestion`} aria-selected={index === active} className="flex h-7 w-full items-center rounded px-2 text-left font-mono text-xs hover:bg-accent aria-selected:bg-accent" id={`${id}-suggestion-${index}`} key={item} onMouseDown={(event) => event.preventDefault()} onMouseEnter={() => setActive(index)} onClick={() => choose(index)} role="option" type="button">
      <span className="truncate">{item}</span>
    </button>)}
  </div>, document.body);
  return <div className="flex h-9 min-w-0 shrink-0 items-center border-t bg-background px-2">
    <span aria-hidden="true" className="w-5 shrink-0 text-base leading-none text-blue-600 dark:text-blue-400">›</span>
    <div className="relative h-8 min-w-0 flex-1 overflow-hidden">
      <span aria-hidden="true" className="pointer-events-none absolute inset-0 overflow-hidden px-1 font-mono text-xs leading-8"><span className="inline-block whitespace-pre" ref={syntax}><JSSyntax code={value} /></span></span>
      <input aria-activedescendant={result ? `${id}-suggestion-${active}` : undefined} aria-autocomplete="list" aria-controls={result ? `${id}-suggestions` : undefined} aria-expanded={Boolean(result)} aria-label={ariaLabel} autoCapitalize="none" autoComplete="off" className="absolute inset-0 h-8 w-full bg-transparent px-1 font-mono text-xs text-transparent caret-foreground outline-none placeholder:text-muted-foreground selection:bg-blue-500/30 disabled:cursor-not-allowed" disabled={disabled} onBlur={() => setResult(undefined)} onChange={(event) => {
        suppress.current = false;
        setValue(event.target.value);
      }} onKeyDown={(event) => {
        if (event.key === "Tab" && result) {
          event.preventDefault();
          choose();
        } else if (event.key === "Enter") {
          event.preventDefault();
          setResult(undefined);
          run();
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          if (result) setActive((index) => (index - 1 + result.items.length) % result.items.length);
          else history(-1);
        } else if (event.key === "ArrowDown") {
          event.preventDefault();
          if (result) setActive((index) => (index + 1) % result.items.length);
          else history(1);
        } else if (event.key === "Escape") {
          setResult(undefined);
        } else if (event.key === " " && event.ctrlKey) {
          event.preventDefault();
          void suggest();
        }
      }} onScroll={(event) => {
        if (syntax.current) syntax.current.style.transform = `translateX(${-event.currentTarget.scrollLeft}px)`;
      }} placeholder={placeholder} ref={input} spellCheck={false} type="text" value={value} />
    </div>
    {menu}
  </div>;
}

interface Props extends Omit<InputProps, "ariaLabel" | "complete" | "placeholder"> { handle: string }

export function JSCConsoleInput({ handle, ...props }: Props) {
  const { fruity } = useSession();
  const complete = useCallback((code: string) => {
    if (!fruity) return Promise.resolve({ items: [], prefix: "" });
    return fruity.jsc.complete(handle, code);
  }, [fruity, handle]);
  return <JSConsoleInput {...props} ariaLabel="JSContext REPL input" complete={complete} placeholder="Evaluate in selected JSContext" />;
}
