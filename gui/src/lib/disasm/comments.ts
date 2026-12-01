import type { LineComment } from "./types.ts";

function offsets(code: string) {
  let block = false;
  return code.split("\n").map((line) => {
    let quote = "";
    for (let i = 0; i < line.length; i++) {
      const pair = line.slice(i, i + 2);
      if (block) { if (pair === "*/") { block = false; i++; } continue; }
      if (quote) { if (line[i] === "\\") i++; else if (line[i] === quote) quote = ""; continue; }
      if (line[i] === '"' || line[i] === "'") { quote = line[i]; continue; }
      if (pair === "/*") { block = true; i++; }
      else if (pair === "//") return i;
    }
    return -1;
  });
}

export function existing(code: string, line: number): LineComment {
  const lines = code.split("\n"), at = offsets(code);
  let start = line - 1, end = start;
  const standalone = (index: number) => index >= 0 && index < lines.length && at[index] >= 0 && !lines[index].slice(0, at[index]).trim();
  if (standalone(start)) {
    while (standalone(start - 1)) start--;
    while (standalone(end + 1)) end++;
  }
  const replace = at[start] >= 0;
  return { line: start + 1, end: end + 1, source: lines.slice(start, end + 1).join("\n"), text: replace ? lines.slice(start, end + 1).map((text, i) => text.slice(at[start + i] + 2).replace(/^ /, "")).join("\n") : "", replace };
}

export function matches(code: string, note: LineComment) {
  return code.split("\n").slice(note.line - 1, note.end ?? note.line).join("\n") === note.source;
}

export function render(code: string, comments: LineComment[]) {
  const notes = new Map(comments.filter((note) => matches(code, note)).map((note) => [note.line, note]));
  const input = code.split("\n"), at = offsets(code);
  const lines: string[] = [], source: number[] = [], annotated: boolean[] = [];
  for (let index = 0; index < input.length; index++) {
    const line = input[index], note = notes.get(index + 1);
    if (note) {
      const indent = /^\s*/.exec(line)![0];
      if (note.text) for (const text of note.text.split(/\r\n|\r|\n/)) {
        lines.push(`${indent}//${text ? ` ${text}` : ""}`);
        source.push(index + 1); annotated.push(true);
      }
      if (note.replace) {
        const prefix = at[index] >= 0 ? line.slice(0, at[index]).trimEnd() : line;
        if (prefix || !note.text) { lines.push(prefix); source.push(index + 1); annotated.push(false); }
        index = (note.end ?? note.line) - 1;
        continue;
      }
    }
    lines.push(line); source.push(index + 1); annotated.push(false);
  }
  return { text: lines.join("\n"), source, annotated };
}
