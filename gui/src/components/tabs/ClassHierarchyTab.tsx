import { FruityHierarchyTab } from "./FruityHierarchyTab";
import { Platform, useSession } from "@/context/SessionContext";
import type { ViewProps } from "@/lib/workspace";

export function ClassHierarchyTab(props: ViewProps<{ className?: string }>) {
  const { platform } = useSession();
  return platform === Platform.Fruity
    ? <FruityHierarchyTab key={props.params.className ?? ""} {...props} />
    : null;
}
