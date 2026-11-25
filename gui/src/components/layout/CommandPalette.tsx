import { control } from "@/lib/workspace";
import { close as closeDocument } from "@/lib/close-document";
import { useRuntimes } from "@/context/RuntimeContext";
import { useTranslation } from "react-i18next";
import {
  X,
  Anchor,
  MapPin,
  Smartphone,
  RotateCcw,
  Sun,
  Moon,
  BarChart3,
  Map,
  Library,
  Search,
  Braces,
  GitFork,
  Bookmark,
  LayoutGrid,
  Binary,
  Cpu,
} from "lucide-react";

import {
  CommandDialog,
  Command,
  CommandInput,
  CommandList,
  CommandEmpty,
  CommandGroup,
  CommandItem,
  CommandSeparator,
} from "@/components/ui/command";
import { useSession } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import { getRouteFeatures, getPanelFeatures } from "@/lib/features";
import { useTheme } from "@/components/providers/ThemeProvider";

const R2_COMMANDS = [
  { id: "binaryOverview", component: "binaryOverview", titleKey: "r2_dashboard", icon: BarChart3 },
  { id: "memoryMaps", component: "memoryMaps", titleKey: "r2_memory_maps", icon: Map },
  { id: "binaries", component: "binaries", titleKey: "r2_binaries", icon: Library },
  { id: "r2Search", component: "r2Search", titleKey: "r2_search", icon: Search },
  { id: "typeEditor", component: "typeEditor", titleKey: "r2_type_editor", icon: Braces },
  { id: "xrefGraph", component: "xrefGraph", titleKey: "r2_xref_graph", icon: GitFork },
  { id: "bookmarks", component: "bookmarks", titleKey: "r2_bookmarks", icon: Bookmark },
  { id: "r2SplitView", component: "r2Disasm", titleKey: "r2_disasm_split", icon: Cpu },
  { id: "r2SplitGraph", component: "r2Graph", titleKey: "r2_graph_split", icon: LayoutGrid },
  { id: "r2SplitHex", component: "r2Hex", titleKey: "r2_hex_split", icon: Binary },
] as const;

interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function CommandPalette({ open, onOpenChange }: CommandPaletteProps) {
  const { t } = useTranslation();
  const runtimes = useRuntimes();
  const { platform, mode } = useSession();
  const { api, openSingletonPanel, resetLayout } = useDock();
  const { theme, setTheme } = useTheme();

  const routes = getRouteFeatures(platform, mode, runtimes);
  const panels = getPanelFeatures(platform, mode, runtimes);

  const close = () => onOpenChange(false);

  return (
    <CommandDialog open={open} onOpenChange={onOpenChange}>
      <Command>
        <CommandInput placeholder={t("search") + "..."} />
        <CommandList>
          <CommandEmpty>{t("no_results")}</CommandEmpty>

          {routes.length > 0 && (
            <CommandGroup heading={t("navigation")}>
              {routes.map((r) => {
                const Icon = r.icon;
                const label = t(r.label);
                return (
                  <CommandItem
                    key={r.route}
                    onSelect={() => {
                      openSingletonPanel({ id: r.route, component: r.route, title: label });
                      close();
                    }}
                  >
                    <Icon className="h-4 w-4" />
                    {label}
                  </CommandItem>
                );
              })}
            </CommandGroup>
          )}

          {panels.length > 0 && (
            <CommandGroup heading={t("tools")}>
              {panels.map((p) => {
                const Icon = p.icon;
                const label = t(p.label);
                return (
                  <CommandItem
                    key={p.id}
                    onSelect={() => {
                      openSingletonPanel({
                        id: p.id,
                        component: p.component,
                        title: label,
                        params: p.params,
                      });
                      close();
                    }}
                  >
                    <Icon className="h-4 w-4" />
                    {label}
                  </CommandItem>
                );
              })}
            </CommandGroup>
          )}

          <CommandGroup heading="Workspace">
            <CommandItem onSelect={() => { close(); control("threads"); }}><Cpu className="size-4" />{t("Threads")}</CommandItem>
            <CommandItem onSelect={() => { close(); control("hooks"); }}><Anchor className="size-4" />Active hooks</CommandItem>
            <CommandItem onSelect={() => { close(); control("device"); }}><Smartphone className="size-4" />{t("device_info")}</CommandItem>
            {platform === "fruity" && <CommandItem onSelect={() => { close(); control("location"); }}><MapPin className="size-4" />{t("simulated_location")}</CommandItem>}
          </CommandGroup>

          <CommandSeparator />
          <CommandGroup heading={t("r2_decompiler")}>
            {R2_COMMANDS.map((item) => {
              const Icon = item.icon;
              const label = t(item.titleKey);
              return (
                <CommandItem
                  key={item.id}
                  onSelect={() => {
                    openSingletonPanel({
                      id: item.id,
                      component: item.component,
                      title: label,
                    });
                    close();
                  }}
                >
                  <Icon className="h-4 w-4" />
                  {label}
                </CommandItem>
              );
            })}
          </CommandGroup>

          <CommandSeparator />
          <CommandGroup heading={t("actions")}>
            <CommandItem disabled={!api?.activePanel || ["home", "files_tab"].includes(api.activePanel.id)} onSelect={() => { const panel = api?.activePanel; close(); if (panel) closeDocument(panel); }}>
              <X className="h-4 w-4" />{t("shortcut_files")}<kbd className="ml-auto text-xs text-muted-foreground">Alt W</kbd>
            </CommandItem>
            <CommandItem
              onSelect={() => {
                setTheme(theme === "dark" ? "light" : "dark");
                close();
              }}
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              {t("toggle_dark_mode")}
            </CommandItem>
            <CommandItem
              onSelect={() => {
                resetLayout();
                close();
              }}
            >
              <RotateCcw className="h-4 w-4" />
              {t("reset_layout")}
            </CommandItem>
          </CommandGroup>
        </CommandList>
      </Command>
    </CommandDialog>
  );
}
