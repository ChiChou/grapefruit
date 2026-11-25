import { useEffect, useState } from "react";

export function usePin(id: string) {
  const state = useState<boolean | null>(null);
  const [, setActive] = state;
  useEffect(() => {
    const change = (event: Event) => {
      const pins = (event as CustomEvent<{ id: string; active: boolean }[]>).detail;
      const pin = pins.find((pin) => pin.id === id);
      if (pin) setActive(pin.active);
    };
    window.addEventListener("pins:changed", change);
    return () => window.removeEventListener("pins:changed", change);
  }, [id, setActive]);
  return state;
}
