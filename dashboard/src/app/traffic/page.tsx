"use client";

import { TrafficPage } from "@/components/network-pages";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return <><PageHeader title="Traffic Inspector">How much data each device sent and received, hour by hour.</PageHeader><TrafficPage /></>;
}
