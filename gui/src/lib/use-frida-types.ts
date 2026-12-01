import { useQuery } from "@tanstack/react-query";

export function useFridaTypes() {
  return useQuery({
    queryKey: ["typescript"],
    queryFn: async (): Promise<Record<string, string>> => {
      const response = await fetch("/api/d.ts/pack");
      if (!response.ok) throw new Error("Failed to load Frida declarations");
      return response.json();
    },
    staleTime: Infinity,
    retry: false,
  });
}
