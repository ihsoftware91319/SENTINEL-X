"use client";

import { PolicyEditor } from "@/components/policies";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return <><PageHeader title="Policy Editor">What SENTINEL X may prepare or do for you when a rule finds something.</PageHeader><PolicyEditor /></>;
}
