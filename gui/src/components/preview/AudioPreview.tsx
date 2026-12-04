import type { Source } from "@/lib/preview";
import { useUrl } from "./useUrl";
export function AudioPreview({ source }: { source: Source }) {
  const { url, error } = useUrl(source);
  if (error) return <p role="alert" className="p-4 text-sm text-destructive">{error.message}</p>;
  return <div className="flex h-full items-center justify-center p-4"><audio aria-label={source.name} controls src={url} className="w-full max-w-lg" /></div>;
}
