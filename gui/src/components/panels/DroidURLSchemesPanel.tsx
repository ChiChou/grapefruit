import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { URLSchemes } from "@/components/shared/URLSchemes";
import { useDroidQuery } from "@/lib/queries";

const attribute = (element: Element, name: string) => element.getAttributeNS("http://schemas.android.com/apk/res/android", name) ?? element.getAttribute(name);

interface DroidURLScheme {
  activity: string;
  schemes: string[];
  hosts: string[];
  browsable: boolean;
  actions: string[];
}

function parseManifestSchemes(xml: string): DroidURLScheme[] {
  const parser = new DOMParser();
  const doc = parser.parseFromString(xml, "text/xml");

  if (doc.documentElement.tagName === "parsererror") {
    return [];
  }

  const result: DroidURLScheme[] = [];

  const activities = doc.querySelectorAll("activity, activity-alias");

  for (const activity of activities) {
    const activityName = attribute(activity, "name") || "";
    const filters = activity.querySelectorAll("intent-filter");

    for (const filter of filters) {
      const dataEls = filter.querySelectorAll("data");
      const schemes: string[] = [];
      const hosts: string[] = [];

      for (const data of dataEls) {
        const scheme = attribute(data, "scheme");
        if (scheme) schemes.push(scheme);
        const host = attribute(data, "host");
        if (host) hosts.push(host);
      }

      if (schemes.length === 0) continue;

      const actions: string[] = [];
      for (const action of filter.querySelectorAll("action")) {
        const name = attribute(action, "name");
        if (name) actions.push(name);
      }

      let browsable = false;
      for (const category of filter.querySelectorAll("category")) {
        if (
          attribute(category, "name") ===
          "android.intent.category.BROWSABLE"
        ) {
          browsable = true;
          break;
        }
      }

      result.push({
        activity: activityName,
        schemes: [...new Set(schemes)],
        hosts: [...new Set(hosts)],
        browsable,
        actions,
      });
    }
  }

  return result;
}

export function DroidURLSchemesPanel() {
  const { t } = useTranslation();
  const { data, isLoading, error } = useDroidQuery(["manifest"], (api) => api.manifest.xml());
  const entries = useMemo(() => data ? parseManifestSchemes(data) : [], [data]);
  return <URLSchemes
    entries={entries.flatMap((entry, index) => entry.schemes.map((scheme) => ({
      id: `${index}:${scheme}`, scheme, name: entry.activity,
      caption: entry.activity.split(".").pop() || entry.activity,
      route: `${scheme}://${entry.hosts[0] ?? ""}${entry.hosts.length > 1 ? ` (+${entry.hosts.length - 1})` : ""}`,
      url: `${scheme}://${entry.hosts.find((host) => !host.includes("*")) ?? ""}`,
      fields: [
        { label: t("urls_activity"), value: entry.activity },
        { label: t("urls_hosts"), value: entry.hosts.join("\n") },
        { label: t("actions"), value: entry.actions.join("\n") },
        { label: t("urls_browsable"), value: t(entry.browsable ? "yes" : "no") },
      ],
    })))}
    loading={isLoading} error={error}
  />;
}
