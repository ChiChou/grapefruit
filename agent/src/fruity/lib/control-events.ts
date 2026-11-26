const names: Record<number, string> = { 0: "Touch down", 1: "Repeated touch", 2: "Drag inside", 3: "Drag outside", 4: "Drag enter", 5: "Drag exit", 6: "Touch up inside", 7: "Touch up outside", 8: "Touch cancel", 12: "Value changed", 13: "Primary action", 14: "Menu action", 16: "Editing began", 17: "Editing changed", 18: "Editing ended", 19: "Editing ended on exit" };
export function events(mask: number) {
  return Array.from({ length: 32 }, (_, bit) => ({ mask: 2 ** bit, name: names[bit] ?? `Event 0x${(2 ** bit).toString(16)}` })).filter((event) => (mask & event.mask) !== 0);
}
