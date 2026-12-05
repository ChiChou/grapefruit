import { useState } from "react";
import type { Image, Region } from "@/lib/lief/types";
import type { Item, Location } from "@/lib/analysis/types";
import { address } from "@/lib/analysis/model";

export function MemoryMap({ image, navigate, select, heading = true }: { heading?: boolean; image: Image; navigate(location: Location): void; select(item: Item): void }) {
  const [selected, setSelected] = useState<Region>();
  const [segment, setSegment] = useState<Region>();
  const contains = (parent: Region, child: Region) => child.segment ? child.segment === parent.name : Number(child.address) >= Number(parent.address) && Number(child.address) + child.size <= Number(parent.address) + parent.size;
  const open = (region: Region) => {
    setSelected(region);
    setSegment(image.segments.includes(region) ? region : image.segments.find((parent) => contains(parent, region)));
    if (region.file_size) navigate({ section: "bytes", item: address(region.offset) });
    select({ id: region.address, name: region.name, address: Number(region.address) });
  };
  return <section aria-label="Memory map" className="flex h-full min-h-0 flex-col">
    {heading && <h2 className="flex h-10 shrink-0 items-center border-b px-3 text-xs font-medium">Memory map</h2>}
    {([['Segments', image.segments], ['Sections', image.sections]] as const).map(([label, regions]) => <div key={label} className="flex min-h-0 flex-1 flex-col border-b last:border-b-0">
      <h3 className="flex shrink-0 items-center justify-between bg-muted/30 px-3 py-1.5 text-[11px] text-muted-foreground">{label}<span>{regions.length}</span></h3>
      <div className="min-h-0 flex-1 overflow-auto">
        <table aria-label={label} className="w-full whitespace-nowrap text-left font-mono text-[11px]">
          <thead className="sticky top-0 bg-sidebar text-muted-foreground"><tr className="[&>th]:px-3 [&>th]:py-1.5 [&>th]:font-normal"><th>Name</th><th>Start</th><th>Size</th><th>Access</th></tr></thead>
          <tbody>{regions.map((region, index) => <tr key={index} onClick={() => open(region)} aria-selected={selected === region || region === segment} data-related={label === "Sections" && segment && contains(segment, region) ? "true" : undefined} className="cursor-pointer border-t border-border/40 hover:bg-accent/50 data-[related=true]:bg-primary/10 aria-selected:bg-accent">
            <td className="px-3 py-1.5"><button type="button" className="text-left text-primary hover:underline disabled:text-muted-foreground disabled:no-underline" title={region.file_size ? `Open ${region.name} in hex` : 'Show references (no file-backed bytes)'}>{region.name}</button></td>
            <td className="px-3 text-muted-foreground">{region.address}</td><td className="px-3" title={`${region.file_size} file bytes`}>{address(region.size)}</td><td className="px-3 text-muted-foreground">{region.permissions}</td>
          </tr>)}</tbody>
        </table>
      </div>
    </div>)}
  </section>;
}
