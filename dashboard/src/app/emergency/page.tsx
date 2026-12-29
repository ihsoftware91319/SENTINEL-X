"use client";

import { Emergency } from "@/components/emergency";
import { ErrorNote, Loading, PageHeader } from "@/components/ui";
import { useDevices } from "@/lib/hooks";

export default function Page() {
  const devices = useDevices();
  return (
    <>
      <PageHeader title="Emergency">What to do first when something is wrong right now.</PageHeader>
      {devices.isPending ? <Loading /> : !devices.data ? <ErrorNote error={devices.error} /> : <Emergency devices={devices.data.filter((d) => d.status === "active")} />}
    </>
  );
}
