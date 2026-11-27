// eslint-disable-next-line no-control-regex
const ANSI_RE = /\x1b\[([0-9;]*)m/g;

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function isBasicFg(code: number): boolean {
  return (code >= 30 && code <= 37) || (code >= 90 && code <= 97);
}

const palette = [
  [12, 12, 12], [197, 15, 31], [19, 161, 14], [193, 156, 0],
  [0, 55, 218], [136, 23, 152], [58, 150, 221], [204, 204, 204],
  [118, 118, 118], [231, 72, 86], [22, 198, 12], [249, 241, 165],
  [59, 120, 255], [180, 0, 158], [97, 214, 214], [242, 242, 242],
];

function themed(index: number): string {
  return `r2-c${index < 8 ? 30 + index : 90 + index - 8}`;
}

export function toHtml(input: string): string {
  let result = "";
  let lastIndex = 0;
  let bold = false;
  let fg = "";
  let color = "";

  function append(text: string) {
    if (!text) return;
    const classes = [fg, bold ? "r2-bold" : ""].filter(Boolean).join(" ");
    const attrs = (classes ? ` class="${classes}"` : "") + (color ? ` style="color:${color}"` : "");
    const escaped = escapeHtml(text);
    result += attrs ? `<span${attrs}>${escaped}</span>` : escaped;
  }

  for (const match of input.matchAll(ANSI_RE)) {
    append(input.slice(lastIndex, match.index));
    lastIndex = match.index! + match[0].length;
    const codes = match[1].split(";").map(Number);
    for (let i = 0; i < codes.length; i++) {
      const code = codes[i];
      if (code === 0) {
        bold = false;
        fg = color = "";
      } else if (code === 1) {
        bold = true;
      } else if (code === 22) {
        bold = false;
      } else if (code === 39) {
        fg = color = "";
      } else if (isBasicFg(code)) {
        fg = `r2-c${code}`;
        color = "";
      } else if (code === 38 && codes[i + 1] === 2) {
        const rgb = codes.slice(i + 2, i + 5);
        i += 4;
        if (rgb.length !== 3 || !rgb.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) continue;
        const index = palette.findIndex((entry) => entry.every((n, j) => n === rgb[j]));
        fg = index < 0 ? "" : themed(index);
        color = index < 0 ? `rgb(${rgb.join(",")})` : "";
      } else if (code === 38 && codes[i + 1] === 5) {
        const n = codes[i + 2];
        i += 2;
        if (!Number.isInteger(n) || n < 0 || n > 255) continue;
        fg = n < 16 ? themed(n) : "";
        color = n < 16 ? "" : color256(n);
      }
    }
  }
  append(input.slice(lastIndex));
  return result;
}

function color256(n: number): string {
  if (n < 16) {
    const basic = [
      "#000", "#c00", "#0c0", "#cc0", "#00c", "#c0c", "#0cc", "#ccc",
      "#666", "#f00", "#0f0", "#ff0", "#00f", "#f0f", "#0ff", "#fff",
    ];
    return basic[n];
  }
  if (n < 232) {
    const i = n - 16;
    const levels = [0, 95, 135, 175, 215, 255];
    const r = levels[Math.floor(i / 36)];
    const g = levels[Math.floor(i / 6) % 6];
    const b = levels[i % 6];
    return `rgb(${r},${g},${b})`;
  }
  const gray = (n - 232) * 10 + 8;
  return `rgb(${gray},${gray},${gray})`;
}
