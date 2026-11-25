import hljs from "highlight.js/lib/core";
import c from "highlight.js/lib/languages/c";
import java from "highlight.js/lib/languages/java";
import javascript from "highlight.js/lib/languages/javascript";

export type Language = "c" | "java" | "javascript" | "assembly";
hljs.registerLanguage("c", c);
hljs.registerLanguage("java", java);
hljs.registerLanguage("javascript", javascript);
hljs.registerLanguage("assembly", (hljs) => ({
  name: "Mobile assembly",
  case_insensitive: true,
  contains: [
    hljs.COMMENT(/;|\/\//, /$/),
    hljs.QUOTE_STRING_MODE, hljs.APOS_STRING_MODE,
    { scope: "number", match: /\b0x[\da-f]+\b|\b\d+(?:\.\d+)?\b/ },
    { scope: "variable", match: /\b(?:[xwrvqpdsbh]\d+(?:\.[0-9]*[bhsd])?|[er]?(?:ax|bx|cx|dx|si|di|sp|bp|ip)|[abcd][hl]|[xyz]mm\d+|r\d+[dwb]?|sp|pc|lr|fp|ip|xzr|wzr|cpsr|nzcv)\b/ },
    { scope: "symbol", match: /\b(?:sym|fcn|str|loc|imp|obj)\.[\w.$:]+|\b\w+:/ },
    { scope: "keyword", match: /\b[a-z][\w./-]*(?=\s|$)/ },
  ],
}));

export function plain(text: string) {
  // Strip terminal styling before syntax highlighting and copying.
  // eslint-disable-next-line no-control-regex
  return text.replace(/\u001b\[[0-9;]*[A-Za-z]/g, "");
}

export function highlight(text: string, language: Language) {
  return hljs.highlight(plain(text), { language, ignoreIllegals: true }).value;
}
