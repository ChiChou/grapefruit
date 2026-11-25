import type { PinNode } from "@agent/common/pins";
import { useQuery } from "@tanstack/react-query";
import { Status, useSession } from "@/context/SessionContext";

export function useHooks(interval = 5000) {
  const { platform, fruity, droid, status, device, pid, socket } = useSession();
  const api = platform === "droid" ? droid : fruity;
  return useQuery({
    queryKey: ["workspace-hooks", device, pid, socket?.id],
    queryFn: async () => {
      const [tree, hooks] = await Promise.all([api!.pins.tree(), api!.hook.userHooks()]);
      const normalize = (nodes: PinNode[]): PinNode[] => nodes.map((node) => ({ ...node, branch: node.branch ?? !!node.children, children: node.children && normalize(node.children) }));
      const nodes = normalize(tree);
      const flatten = (nodes: PinNode[]): PinNode[] => nodes.flatMap((node) => [node, ...flatten(node.children ?? [])]);
      return { tree: nodes, pins: flatten(nodes), hooks };
    },
    enabled: !!api && status === Status.Ready,
    refetchInterval: interval,
    gcTime: 0,
  });
}
