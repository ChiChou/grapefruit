import { useEffect, useRef, useState } from "react";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import { useTranslation } from "react-i18next";
import { Search, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export type Point = [number, number];
interface Place { geometry: { coordinates: [number, number] }; properties: { name?: string; city?: string; country?: string; street?: string; housenumber?: string } }
const icon = L.divIcon({ className: "", html: '<span style="display:block;width:18px;height:18px;border:3px solid white;border-radius:50%;background:#f59e0b;box-shadow:0 1px 6px #0008"></span>', iconSize: [18, 18], iconAnchor: [9, 9] });

export function FruityGeolocationPanel({ point, onSelect, disabled = false }: { point: Point | null; onSelect(point: Point | null): Promise<void>; disabled?: boolean }) {
  const { t } = useTranslation();
  const host = useRef<HTMLDivElement>(null);
  const initial = useRef(point);
  const map = useRef<L.Map | null>(null);
  const marker = useRef<L.Marker | null>(null);
  const latest = useRef({ onSelect, disabled });
  latest.current = { onSelect, disabled };
  const [query, setQuery] = useState("");
  const [places, setPlaces] = useState<Place[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const abort = useRef<AbortController | null>(null);
  const cache = useRef(new Map<string, Place[]>());
  const lastSearch = useRef(0);
  const apply = useRef<(value: Point | null) => Promise<void>>(async () => {});
  apply.current = async (value) => {
    if (latest.current.disabled) return;
    setBusy(true); setError("");
    try { await latest.current.onSelect(value); }
    catch (err) { setError(String(err)); }
    finally { setBusy(false); }
  };
  useEffect(() => {
    if (!host.current) return;
    let center: Point = initial.current ?? [37.3344, -122.008];
    let zoom = 14;
    try { const saved = JSON.parse(localStorage.getItem("MAP_PICKER_STATE") ?? "null"); if (saved) { center = initial.current ?? saved.center; zoom = saved.zoom; } } catch {}
    const instance = L.map(host.current).setView(center, zoom);
    map.current = instance;
    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", { maxZoom: 19, attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>' }).addTo(instance);
    instance.on("click", (event: L.LeafletMouseEvent) => { void apply.current([event.latlng.lat, event.latlng.lng]); });
    instance.on("moveend", () => { const center = instance.getCenter(); localStorage.setItem("MAP_PICKER_STATE", JSON.stringify({ center: [center.lat, center.lng], zoom: instance.getZoom() })); });
    const observer = new ResizeObserver(() => instance.invalidateSize());
    observer.observe(host.current);
    return () => { observer.disconnect(); instance.remove(); map.current = null; marker.current = null; abort.current?.abort(); };
  }, []);
  useEffect(() => {
    const instance = map.current;
    if (!instance) return;
    marker.current?.remove(); marker.current = null;
    if (!point) return;
    const pin = L.marker(point, { icon, draggable: !disabled, title: t("simulated_location") }).addTo(instance);
    pin.on("dragend", () => { const next = pin.getLatLng(); void apply.current([next.lat, next.lng]); });
    marker.current = pin;
  }, [point, disabled, t]);
  async function search() {
    const text = query.trim();
    if (!text || busy) return;
    setError(""); setPlaces([]);
    const coordinates = /^(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)$/.exec(text);
    if (coordinates) {
      const next: Point = [Number(coordinates[1]), Number(coordinates[2])];
      if (Math.abs(next[0]) > 90 || Math.abs(next[1]) > 180) { setError(t("location_invalid")); return; }
      map.current?.setView(next, 15); await apply.current(next); return;
    }
    if (cache.current.has(text)) { setPlaces(cache.current.get(text)!); return; }
    if (Date.now() - lastSearch.current < 1000) return;
    lastSearch.current = Date.now();
    abort.current?.abort(); abort.current = new AbortController();
    setBusy(true);
    try {
      const response = await fetch(`https://photon.komoot.io/api/?q=${encodeURIComponent(text)}&limit=5`, { signal: abort.current.signal });
      if (!response.ok) throw new Error(t("location_search_failed"));
      const data = await response.json() as { features: Place[] };
      cache.current.set(text, data.features); setPlaces(data.features);
      if (!data.features.length) setError(t("no_results"));
    } catch (err) { if (!abort.current?.signal.aborted) setError(String(err)); }
    finally { setBusy(false); }
  }
  return <div className="flex h-full min-h-0 flex-col">
    <form className="flex shrink-0 items-center gap-2 border-b p-2" onSubmit={(event) => { event.preventDefault(); void search(); }}>
      <Input data-search
              aria-label={t("location_search")} placeholder={t("location_search")} value={query} onChange={(e) => setQuery(e.target.value)} className="h-8 text-xs" />
      <Button type="submit" variant="ghost" size="icon-sm" aria-label={t("search")} disabled={busy || disabled}>{busy ? <Loader2 className="size-4 animate-spin" /> : <Search className="size-4" />}</Button>
    </form>
    {error && <p role="alert" className="border-b px-3 py-2 text-xs text-destructive">{error}</p>}
    {!!places.length && <div className="max-h-40 shrink-0 overflow-auto border-b">{places.map((place, i) => <button key={i} type="button" className="block w-full px-3 py-2 text-left text-xs hover:bg-accent" onClick={() => { const [lng, lat] = place.geometry.coordinates; const next: Point = [lat, lng]; map.current?.setView(next, 15); setPlaces([]); void apply.current(next); }}>{[place.properties.name, place.properties.street, place.properties.city, place.properties.country].filter(Boolean).join(", ")}</button>)}</div>}
    <div ref={host} className="min-h-0 flex-1" />
    <div className="flex h-10 shrink-0 items-center gap-2 border-t px-3 text-xs"><span className="mr-auto font-mono text-muted-foreground">{point ? point.map((n) => n.toFixed(6)).join(", ") : t("simulated_location")}</span>{point && <Button variant="ghost" size="sm" disabled={busy || disabled} onClick={() => void apply.current(null)}>{t("stop")}</Button>}<a href="https://photon.komoot.io" target="_blank" rel="noreferrer" className="text-[10px] text-muted-foreground">Photon</a></div>
  </div>;
}
