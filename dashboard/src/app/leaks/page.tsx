"use client";

import { LeakCheck } from "@/components/leaks";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return <><PageHeader title="Leak Check">Finds out whether a password was stolen from some website, without sending the password.</PageHeader><LeakCheck /></>;
}
