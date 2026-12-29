"use client";

import { Posture } from "@/components/posture";
import { ErrorNote, Loading, PageHeader } from "@/components/ui";
import { useDevices } from "@/lib/hooks";

export default function Page() {
  const devices = useDevices();
  return (
    <>
      <PageHeader title="Security Posture">Which protections are on, which are off, and what to do about it.</PageHeader>
      {devices.isPending ? <Loading /> : !devices.data ? <ErrorNote error={devices.error} /> : <Posture devices={devices.data.filter((d) => d.status === "active")} />}
    </>
  );
}
