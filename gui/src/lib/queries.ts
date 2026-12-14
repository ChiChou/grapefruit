import { Status, useSession, type PlatformType } from "@/context/SessionContext";
import type { AsyncFruityRPC, AsyncDroidRPC, CommonRPC } from "@/lib/rpc";
import {
  useQuery,
  useMutation,
  useQueryClient,
  type UseQueryOptions,
  type UseMutationOptions,
} from "@tanstack/react-query";

function createRpcQuery<API>(
  select: (session: ReturnType<typeof useSession>) => API | null,
  platform?: PlatformType,
) {
  return function <T>(
    key: string[],
    queryFn: (api: API) => Promise<T>,
    options?: Omit<UseQueryOptions<T, Error>, "queryKey" | "queryFn">,
  ) {
    const session = useSession();
    const api = select(session);
    const { device, identifier, socket, status } = session;

    return useQuery({
      queryKey: [platform ?? session.platform, ...key, device, identifier, socket?.id],
      queryFn: () => queryFn(api!),
      staleTime: Infinity,
      gcTime: 0,
      ...options,
      enabled: !!api && status === Status.Ready && (options?.enabled ?? true),
    });
  };
}

function createRpcMutation<API>(
  getApi: () => API | null | undefined,
) {
  return function <TData, TVariables>(
    mutationFn: (api: API, variables: TVariables) => Promise<TData>,
    options?: Omit<UseMutationOptions<TData, Error, TVariables>, "mutationFn">,
  ) {
    const api = getApi();

    return useMutation({
      mutationFn: (variables: TVariables) => mutationFn(api!, variables),
      ...options,
    });
  };
}

export const useFruityQuery = createRpcQuery<AsyncFruityRPC>((s) => s.fruity, "fruity");
export const useDroidQuery = createRpcQuery<AsyncDroidRPC>((s) => s.droid, "droid");
export const usePlatformQuery = createRpcQuery<CommonRPC>(
  (s) => s.platform ? s[s.platform] : null,
);

export const useFruityMutation = createRpcMutation<AsyncFruityRPC>(() => useSession().fruity);
export const useDroidMutation = createRpcMutation<AsyncDroidRPC>(() => useSession().droid);

export { useQueryClient };
