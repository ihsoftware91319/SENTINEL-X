"use client";

import { Suspense } from "react";
import { CapabilityLabel, ErrorNote, Loading, PageHeader, Panel } from "@/components/ui";
import type { Device, Feature } from "@/lib/api";
import { AnalystModule } from "@/components/analyst";
import { AttackDrill } from "@/components/drill";
import { AutomationCenter } from "@/components/automation";
import { FileWatch } from "@/components/file-watch";
import { FirewallModule } from "@/components/firewall";
import { InventoryModule } from "@/components/inventory";
import { ThreatCenter } from "@/components/threats";
import { PhoneGuard } from "@/components/phone-guard";
import { Forensics } from "@/components/forensics";
import { PrivacyGuard } from "@/components/privacy-guard";
import { Reports } from "@/components/reports";
import { SecureVault } from "@/components/vault";
import { ProgramIntelligence } from "@/components/programs";
import { Biometrics, SignalStudio } from "@/components/signals";
import { SensorTable } from "@/components/sensor-table";
import { sensors } from "@/lib/facts";
import { useCatalog, useDevices } from "@/lib/hooks";

const PLAN: Record<Feature["classification"], string> = {
  NOW: "Can be built fully", LIMITED: "Can be built with limits", ADAPTER: "Adapter for hardware that supports it",
  VENDOR: "Waiting on the manufacturer", NOT_POSSIBLE: "Not possible with current OS permissions",
};
const STATE: Record<Feature["state"], string> = { WORKING: "Working", PARTIAL: "Partly working", PLANNED: "Not built yet" };

function Support({ feature, devices }: { feature: Feature; devices: Device[] }) {
  const { windows, android } = feature.capability;
  const rows = devices.flatMap((d) => {
    const key = d.platform === "android" ? android : windows;
    const found = key ? d.capabilities.find((c) => c.key === key) : undefined;
    return found ? [{ d, found }] : [];
  });
  if (rows.length === 0) return null;
  return (
    <ul className="mt-2 space-y-1">
      {rows.map(({ d, found }) => (
        <li key={d.id} className="flex flex-wrap items-center gap-x-3 text-sm"><span className="text-soft">{d.name}</span><CapabilityLabel value={found.status} /></li>
      ))}
    </ul>
  );
}

export function ModuleView({ id }: { id: string }) {
  // The timeline fills the whole window, like the Command Center.
  if (id === "forensics") return <Suspense fallback={<Loading />}><Forensics /></Suspense>;
  return <PlainModule id={id} />;
}

function PlainModule({ id }: { id: string }) {
  const catalog = useCatalog();
  const devices = useDevices();
  if (catalog.isPending) return <Loading />;
  if (!catalog.data) return <ErrorNote error={catalog.error} />;
  const module = catalog.data.modules.find((m) => m.id === id);
  const features = catalog.data.features.filter((f) => f.module === id);
  const active = devices.data?.filter((d) => d.status === "active") ?? [];
  const started = features.some((f) => f.state !== "PLANNED");
  const listed = id === "sensors" ? active.filter((d) => sensors(d).length > 0) : [];
  return (
    <>
      <PageHeader title={module?.name ?? id}>{module?.summary}</PageHeader>
      {(id === "windows" || id === "network") && devices.data && <div className="mb-5"><Suspense fallback={<Loading />}><InventoryModule key={id} devices={active} module={id} /></Suspense></div>}
      {id === "threats" && devices.data && <div className="mb-5"><ThreatCenter devices={active} /></div>}
      {id === "firewall" && devices.data && <div className="mb-5"><FirewallModule devices={active} /></div>}
      {id === "files" && devices.data && <div className="mb-5"><FileWatch devices={active} /></div>}
      {id === "drill" && devices.data && <div className="mb-5"><AttackDrill devices={active} /></div>}
      {id === "privacy" && devices.data && <div className="mb-5"><PrivacyGuard devices={active} /></div>}
      {id === "automation" && devices.data && <div className="mb-5"><AutomationCenter devices={active} /></div>}
      {(id === "presence" || id === "antitheft") && devices.data && <div className="mb-5"><PhoneGuard devices={active} view={id} /></div>}
      {id === "apps" && devices.data && <div className="mb-5"><ProgramIntelligence devices={active} /></div>}
      {id === "sensors" && devices.data && <div className="mb-5"><SignalStudio devices={active} /></div>}
      {id === "biometric" && devices.data && <div className="mb-5"><Biometrics devices={active} /></div>}
      {id === "reports" && devices.data && <div className="mb-5"><Reports devices={active} /></div>}
      {id === "vault" && <div className="mb-5"><SecureVault /></div>}
      {id === "analyst" && <div className="mb-5"><AnalystModule /></div>}
      {listed.map((d) => (
        <div key={d.id} className="mb-5"><Panel title={`Sensors in ${d.name}`} flush><SensorTable rows={sensors(d)} label={`Sensors in ${d.name}`} /></Panel></div>
      ))}
      <p className="mt-8 mb-5 max-w-[70ch] px-4 text-soft sm:px-5">
        {started ? "Only part of this module is built. " : "This module is not built yet, so it shows no data. "}
        Below is what it will do, what limits it, and what your enrolled devices report they support.
      </p>
      <Panel title={started ? "Features" : "Planned features"} flush>
        <ul>
          {features.map((f) => (
            <li key={f.id} className="grid gap-x-8 gap-y-1 border-t border-line px-4 py-4 first:border-t-0 sm:px-5 md:grid-cols-[minmax(0,1fr)_17rem]">
              <div>
                <p className="font-medium">{f.name}</p>
                {f.note && <p className="mt-1 max-w-[65ch] text-soft">{f.note}</p>}
                <Support feature={f} devices={active} />
              </div>
              <p className="text-sm text-soft md:text-right">{PLAN[f.classification]}<span className="block text-faint">{STATE[f.state]}</span></p>
            </li>
          ))}
        </ul>
      </Panel>
    </>
  );
}
