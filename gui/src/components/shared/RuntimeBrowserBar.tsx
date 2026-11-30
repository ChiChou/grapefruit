import type { ReactNode } from "react";
import { Search } from "lucide-react";

import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";


interface Option<T extends string> {
  value: T;
  label: string;
}

interface Props<T extends string> {
  modules: ReactNode;
  filter: T;
  filters: Option<T>[];
  onFilterChange: (filter: T) => void;
  search: string;
  onSearchChange: (search: string) => void;
  placeholder: string;
}


function Segment<T extends string>({ value, options, onChange, label }: { value: T; options: Option<T>[]; onChange(value: T): void; label: string }) {
  return <div role="group" aria-label={label} className="flex h-9 min-w-0 flex-1 items-stretch overflow-x-auto">
    {options.map((option) => <button key={option.value} type="button" aria-pressed={value === option.value} onClick={() => onChange(option.value)} className={cn("shrink-0 border-b-2 border-transparent px-2 text-[11px] text-muted-foreground hover:text-foreground", value === option.value && "border-primary text-foreground")}>{option.label}</button>)}
  </div>;
}

export function RuntimeExplorerBar<T extends string>({ modules, filter, filters, onFilterChange, search, onSearchChange, placeholder }: Props<T>) {
  return <div className="shrink-0 border-b">
    <div className="flex min-w-0 items-center gap-1 border-b px-2">
      <Segment value={filter} options={filters} onChange={onFilterChange} label="Runtime type" />
      <div className="shrink-0">{modules}</div>
    </div>
    <div className="px-2 py-1.5"><div className="relative min-w-0">
      <Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" />
      <Input data-search aria-label={placeholder} placeholder={placeholder} value={search} onChange={(event) => onSearchChange(event.target.value)} className="h-7 pl-7 text-xs" />
    </div></div>
  </div>;
}
