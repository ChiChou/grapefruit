import { useMemo } from "react";
import { Marked } from "marked";
import { useTheme } from "../providers/ThemeProvider";

const escape = (text: string) => text.replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]!);
const parser = new Marked({ renderer: {
  html: ({ text }) => escape(text),
  image: ({ text }) => escape(text),
  link({ href, tokens }) {
    const text = this.parser.parseInline(tokens);
    return /^https?:\/\//i.test(href) ? `<a href="${escape(href)}" target="_blank" rel="noopener noreferrer">${text}</a>` : text;
  },
} });

export default function MarkdownFrame({ markdown, notices = [] }: { markdown: string; notices?: { name: string; text: string }[] }) {
  const { theme } = useTheme();
  const document = useMemo(() => {
    const content = parser.parse(markdown, { async: false }) + notices.map((notice) => `<h2>${escape(notice.name)}</h2>${/\.md$/i.test(notice.name) ? parser.parse(notice.text, { async: false }) : `<pre>${escape(notice.text)}</pre>`}`).join("");
    return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><style>
      :root { color-scheme: ${theme === "system" ? "light dark" : theme}; }
      body { margin: 0; padding: 24px; font: 14px/1.65 system-ui,sans-serif; background: light-dark(#fff,#101012); color: light-dark(#242428,#dddde2); overflow-wrap: anywhere; }
      h1 { font-size: 22px; margin-top: 0; } h2 { font-size: 16px; margin-top: 28px; } h3 { font-size: 14px; }
      a { color: light-dark(#1868a8,#79b9f1); text-underline-offset: 3px; }
      pre { white-space: pre-wrap; font: 12px/1.65 ui-monospace,monospace; } code { font-size: .9em; }
      hr { border: 0; border-top: 1px solid light-dark(#ddd,#333); margin: 24px 0; }
      li { margin: 6px 0; } table { border-collapse: collapse; } td,th { padding: 6px; border: 1px solid light-dark(#ddd,#333); }
    </style></head><body>${content}</body></html>`;
  }, [markdown, notices, theme]);
  return <iframe title="License documentation" sandbox="allow-popups allow-popups-to-escape-sandbox" referrerPolicy="no-referrer" srcDoc={document} className="h-full w-full border-0" />;
}
