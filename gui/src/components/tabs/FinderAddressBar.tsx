import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronRight, Ellipsis } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

interface Segment {
  label: string;
  path: string;
}

interface Props {
  path: string;
  root: string | null;
  rootLabel: string;
  onNavigate: (path: string) => Promise<boolean>;
}

function parts(path: string, root: string | null, rootLabel: string): Segment[] {
  const inRoot = !!root && (path === root || (root === "/" ? path.startsWith("/") : path.startsWith(`${root}/`)));
  const base = inRoot ? root : "";
  const tail = path.slice(base?.length ?? 0).split("/").filter(Boolean);
  const segments: Segment[] = [{ label: inRoot ? rootLabel : "/", path: inRoot ? root! : "/" }];
  let current = inRoot ? root! : "";
  for (const label of tail) {
    current = `${current}/${label}`;
    segments.push({ label, path: current });
  }
  return segments;
}

export function FinderAddressBar({ path, root, rootLabel, onNavigate }: Props) {
  const { t } = useTranslation();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(path);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const host = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const segments = useMemo(() => parts(path, root, rootLabel), [path, root, rootLabel]);
  const hidden = segments.length > 4 ? segments.slice(1, -2) : [];
  const shown = hidden.length ? [segments[0], ...segments.slice(-2)] : segments;

  const edit = () => {
    setDraft(path);
    setFailed(false);
    setEditing(true);
  };

  useEffect(() => {
    setDraft(path);
    setEditing(false);
    setFailed(false);
  }, [path]);

  useEffect(() => {
    if (!editing) return;
    requestAnimationFrame(() => input.current?.select());
  }, [editing]);

  useEffect(() => {
    const keydown = (event: KeyboardEvent) => {
      if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "l") return;
      const scope = host.current?.closest<HTMLElement>("[data-finder]");
      if (!scope?.getClientRects().length) return;
      if (!scope.contains(document.activeElement) && !scope.matches(":hover")) return;
      event.preventDefault();
      edit();
    };
    document.addEventListener("keydown", keydown);
    return () => document.removeEventListener("keydown", keydown);
  });

  const navigate = async (target: string) => {
    setBusy(true);
    setFailed(false);
    const ok = await onNavigate(target);
    setBusy(false);
    if (!ok) setFailed(true);
    return ok;
  };

  const submit = async () => {
    const target = draft.trim();
    if (!target) return;
    if (target === path) {
      setEditing(false);
      return;
    }
    if (await navigate(target)) setEditing(false);
  };

  if (editing) {
    return (
      <div ref={host} className="min-w-32 flex-1">
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <Input
            ref={input}
            value={draft}
            disabled={busy}
            aria-label={t("path")}
            aria-invalid={failed}
            className="h-7 w-full font-mono text-xs aria-invalid:border-destructive"
            onChange={(event) => {
              setDraft(event.target.value);
              setFailed(false);
            }}
            onKeyDown={(event) => {
              if (event.key === "Escape") {
                setDraft(path);
                setEditing(false);
              }
            }}
            onBlur={() => {
              if (!busy && !failed) setEditing(false);
            }}
          />
        </form>
      </div>
    );
  }

  return (
    <div
      ref={host}
      role="navigation"
      aria-label={t("path")}
      title={path}
      className="flex h-7 min-w-32 flex-1 items-center overflow-hidden rounded-md border bg-background px-1"
      onClick={(event) => {
        if (event.target === event.currentTarget) edit();
      }}
    >
      <span data-testid="browser-directory" aria-hidden="true" className="sr-only">{path}</span>
      {shown.map((segment, index) => {
        const sourceIndex = hidden.length && index > 0 ? segments.length - (shown.length - index) : index;
        const current = sourceIndex === segments.length - 1;
        return (
          <div key={segment.path} className="flex min-w-0 items-center">
            {index > 0 && <ChevronRight className="size-3 shrink-0 text-muted-foreground" />}
            {index === 1 && hidden.length > 0 && (
              <>
                <DropdownMenu>
                  <DropdownMenuTrigger render={<Button variant="ghost" size="icon-xs" aria-label={t("path")} />}>
                    <Ellipsis className="size-3.5" />
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="start" className="min-w-48">
                    {hidden.map((item) => (
                      <DropdownMenuItem key={item.path} onClick={() => void navigate(item.path)}>{item.label}</DropdownMenuItem>
                    ))}
                  </DropdownMenuContent>
                </DropdownMenu>
                <ChevronRight className="size-3 shrink-0 text-muted-foreground" />
              </>
            )}
            <button
              type="button"
              aria-current={current ? "page" : undefined}
              className="min-w-0 truncate rounded px-1.5 py-0.5 text-xs hover:bg-muted"
              onClick={() => current ? edit() : void navigate(segment.path)}
            >
              {segment.label}
            </button>
          </div>
        );
      })}
    </div>
  );
}
