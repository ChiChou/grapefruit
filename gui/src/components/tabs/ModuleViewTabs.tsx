import type { ViewProps } from "@/lib/workspace";

import { ImportsListView } from "../views/ImportsListView";
import { SectionsListView } from "../views/SectionsListView";
import { ClassesListView } from "../views/ClassesListView";
import { SymbolsListView } from "../views/SymbolsListView";
import { ExportedListView } from "../views/ExportedListView";

interface ModuleViewParams {
  path: string;
}

export function ModuleImportsTab({
  params,
}: ViewProps<ModuleViewParams>) {
  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden">
      <ImportsListView path={params.path} />
    </div>
  );
}

export function ModuleSectionsTab({
  params,
}: ViewProps<ModuleViewParams>) {
  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden">
      <SectionsListView path={params.path} />
    </div>
  );
}

export function ModuleClassesTab({
  params,
}: ViewProps<ModuleViewParams>) {
  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden">
      <ClassesListView path={params.path} />
    </div>
  );
}

export function ModuleSymbolsTab({
  params,
}: ViewProps<ModuleViewParams>) {
  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden">
      <SymbolsListView path={params.path} />
    </div>
  );
}

export function ModuleExportedTab({
  params,
}: ViewProps<ModuleViewParams>) {
  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden">
      <ExportedListView path={params.path} />
    </div>
  );
}
