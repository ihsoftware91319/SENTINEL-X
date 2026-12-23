"use client";

import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import {
  Activity, AppWindow, BrainCircuit, FileSearch, FileText, Fingerprint, Flame, Gauge, LogOut, Laptop, MapPin, Menu,
  MonitorCog, Radar, Radio, Settings, Shield, ShieldAlert, Smartphone, UserCheck, Vault, Watch, Workflow, X,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { api, ApiError } from "@/lib/api";
import { useCatalog, useLive, useMe } from "@/lib/hooks";
import { Button, cx, ErrorNote } from "./ui";

const HREF: Record<string, string> = {
  overview: "/", devices: "/devices", manager: "/manager", settings: "/settings",
};
export const moduleHref = (id: string) => HREF[id] ?? `/m/${id}`;

const GROUPS: [string, [id: string, icon: typeof Gauge, label: string][]][] = [
  ["Monitor", [
    ["overview", Gauge, "Command Center"], ["devices", Laptop, "Device Intelligence"], ["network", Radar, "Network Radar"],
    ["threats", ShieldAlert, "Threat Center"],
  ]],
  ["Endpoints", [
    ["android", Smartphone, "Android Security"], ["windows", AppWindow, "Windows Security"],
    ["apps", Shield, "Application Security"], ["firewall", Flame, "Firewall"],
  ]],
  ["Presence", [
    ["biometric", Fingerprint, "Biometric Security"], ["sensors", Activity, "Sensor Intelligence"],
    ["presence", UserCheck, "Owner Presence"], ["wearable", Watch, "Smartwatch Integration"],
    ["antitheft", MapPin, "Anti-Theft"],
  ]],
  ["Respond", [
    ["forensics", FileSearch, "Digital Forensics"], ["vault", Vault, "Secure Vault"],
    ["analyst", BrainCircuit, "AI Analyst"], ["automation", Workflow, "Automation Center"], ["reports", FileText, "Reports"],
  ]],
  ["Manage", [["manager", MonitorCog, "Device Manager"], ["settings", Settings, "Settings"]]],
];

function Nav({ onNavigate }: { onNavigate?: () => void }) {
  const path = usePathname().replace(/\/$/, "") || "/";
  const catalog = useCatalog();
  const built = new Set(catalog.data?.features.filter((f) => f.state !== "PLANNED").map((f) => f.module));
  return (
    <nav aria-label="Main" className="space-y-5 px-3 pb-6">
      {GROUPS.map(([group, items]) => (
        <div key={group}>
          <p className="px-2 pb-1 text-xs text-faint">{group}</p>
          <ul>
            {items.map(([id, Icon, label]) => {
              const href = moduleHref(id);
              const active = href === "/" ? path === "/" : path === href || path.startsWith(`${href}/`);
              const planned = catalog.data && !built.has(id);
              return (
                <li key={id}>
                  <Link
                    href={href}
                    onClick={onNavigate}
                    aria-current={active ? "page" : undefined}
                    className={cx(
                      "flex min-h-9 items-center gap-3 rounded-md px-2 text-sm transition-colors",
                      active ? "bg-raised font-medium text-ink" : "text-soft hover:bg-raised hover:text-ink",
                    )}
                  >
                    <Icon size={16} aria-hidden className={active ? "text-accent" : "text-faint"} />
                    <span className="min-w-0 flex-1 truncate">{label}</span>
                    {planned && <span className="text-xs text-faint">Planned</span>}
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

function Brand() {
  return (
    <span className="flex items-center gap-2 font-display font-semibold tracking-tight">
      <Shield size={18} className="text-accent" aria-hidden /> SENTINEL X
    </span>
  );
}

function SignedIn({ children }: { children: ReactNode }) {
  const me = useMe();
  const router = useRouter();
  const client = useQueryClient();
  const live = useLive(me.isSuccess);
  const [menu, setMenu] = useState(false);
  const signedOut = me.error instanceof ApiError && me.error.status === 401;
  useEffect(() => {
    if (signedOut) router.replace("/login");
  }, [signedOut, router]);

  if (me.error && !signedOut) {
    return (
      <main className="mx-auto max-w-lg space-y-4 p-8">
        <Brand />
        <ErrorNote error={me.error} />
        <Button onClick={() => void me.refetch()}>Try again</Button>
      </main>
    );
  }
  if (!me.data || signedOut) return <p role="status" className="p-8 text-soft">Checking your session…</p>;

  const signOut = async () => {
    try {
      await api("/auth/logout", "POST");
    } finally {
      client.clear();
      router.replace("/login");
    }
  };

  return (
    <div className="lg:grid lg:min-h-screen lg:grid-cols-[17rem_minmax(0,1fr)]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-20 focus:m-2 focus:rounded-md focus:bg-raised focus:px-3 focus:py-2">
        Skip to content
      </a>
      <aside className="hidden border-r border-line bg-panel lg:block">
        <div className="sticky top-0 max-h-screen overflow-y-auto">
          <div className="px-5 py-4"><Brand /></div>
          <Nav />
        </div>
      </aside>
      <div className="min-w-0">
        <header className="sticky top-0 z-10 flex min-h-14 items-center gap-2 border-b border-line bg-base px-4 sm:px-6">
          <Button kind="quiet" className="-ml-2 px-3 lg:hidden" aria-expanded={menu} aria-controls="mobile-nav" aria-label="Menu" onClick={() => setMenu(!menu)}>
            {menu ? <X size={20} aria-hidden /> : <Menu size={20} aria-hidden />}
          </Button>
          <span className="lg:hidden"><Brand /></span>
          <span role="status" className="ml-auto flex items-center gap-2 text-sm text-soft">
            <Radio size={15} className={live ? "text-ok" : "text-warn"} aria-hidden /> {live ? "Live" : "Reconnecting"}
          </span>
          <span className="hidden max-w-40 truncate border-l border-line pl-3 text-sm sm:block">{me.data.username}</span>
          <Button kind="quiet" className="px-3" aria-label="Sign out" title="Sign out" onClick={() => void signOut()}>
            <LogOut size={17} aria-hidden />
          </Button>
        </header>
        {menu && (
          <div id="mobile-nav" className="border-b border-line bg-panel pt-4 lg:hidden"><Nav onNavigate={() => setMenu(false)} /></div>
        )}
        <main id="main" className="mx-auto max-w-[80rem] p-4 sm:p-6 lg:p-8">{children}</main>
      </div>
    </div>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const path = usePathname();
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status >= 400 && e.status < 500),
            staleTime: 5_000,
          },
        },
      }),
  );
  return (
    <QueryClientProvider client={client}>
      {path.startsWith("/login") ? children : <SignedIn>{children}</SignedIn>}
    </QueryClientProvider>
  );
}
