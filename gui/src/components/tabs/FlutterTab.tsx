import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  FlutterChannels,
  FlutterEngines,
  Issues,
  SnapshotActions,
} from "@/components/shared/RuntimeInspector";
import { usePlatformQuery } from "@/lib/queries";
import { FlutterMethodChannelsTab } from "./FlutterMethodChannelsTab";

export function FlutterTab() {
  const { t } = useTranslation();
  const [tab, setTab] = useState("engines");
  const [channel, setChannel] = useState("");
  const query = usePlatformQuery(["flutterInspect"], (api) =>
    api.flutter.inspect(),
  );
  return (
    <div className="flex h-full min-h-0 flex-col">
      <Tabs
        value={tab}
        onValueChange={(value) => setTab(String(value))}
        className="shrink-0"
      >
        <TabsList variant="line" className="w-full justify-start border-b px-3">
          <TabsTrigger value="engines">{t("runtime_engines")}</TabsTrigger>
          <TabsTrigger value="channels">{t("runtime_channels")}</TabsTrigger>
          <TabsTrigger value="traffic">{t("runtime_traffic")}</TabsTrigger>
        </TabsList>
      </Tabs>
      <div hidden={tab === "traffic"} className="flex min-h-0 flex-1 flex-col">
        <SnapshotActions
          name="flutter"
          value={query.data}
          busy={query.isFetching}
          refresh={() => query.refetch()}
        />
        <Issues error={query.error} issues={query.data?.issues} />
        <div hidden={tab !== "engines"} className="min-h-0 flex-1">
          <FlutterEngines data={query.data} />
        </div>
        <div hidden={tab !== "channels"} className="min-h-0 flex-1">
          <FlutterChannels
            data={query.data}
            select={(name) => {
              setChannel(name);
              setTab("traffic");
            }}
          />
        </div>
      </div>
      <div hidden={tab !== "traffic"} className="min-h-0 flex-1">
        <FlutterMethodChannelsTab channel={channel} />
      </div>
    </div>
  );
}
