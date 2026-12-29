"use client";

import { NamesPage } from "@/components/network-pages";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return <><PageHeader title="DNS Intelligence">Before a program reaches a website, it looks up its name. These are the names your computer remembers.</PageHeader><NamesPage /></>;
}
