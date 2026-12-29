"use client";

import { IntegrationsHub } from "@/components/integrations";
import { ErrorNote, Loading, PageHeader } from "@/components/ui";
import { useDevices } from "@/lib/hooks";

export default function Page() {
  const devices = useDevices();
  return (
    <>
      <PageHeader title="Integrations">Every outside service SENTINEL X can use, whether it is on, and what it gets to see.</PageHeader>
      {devices.isPending ? <Loading /> : !devices.data ? <ErrorNote error={devices.error} /> : <IntegrationsHub devices={devices.data.filter((d) => d.status === "active")} />}
    </>
  );
}
