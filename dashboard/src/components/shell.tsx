"use client";

import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import {
  Activity, AppWindow, BrainCircuit, Eye, FileLock2, FileSearch, FileText, Fingerprint, Flame, Gauge, LogOut, Laptop, Map as MapIcon, MapPin, Menu,
  MonitorCog, Radar, Radio, Settings, Shield, ShieldAlert, Smartphone, UserCheck, Vault, Watch, Workflow, X,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { api, ApiError } from "@/lib/api";
import { useCatalog, useLive, useMe } from "@/lib/hooks";
import { AskBar } from "./ask-bar";
import { Chime } from "./sound";
import { Button, cx, ErrorNote } from "./ui";

const HREF: Record<string, string> = {
  overview: "/", map: "/map", devices: "/devices", manager: "/manager", settings: "/settings",
};
export const moduleHref = (id: string) => HREF[id] ?? `/m/${id}`;

const GROUPS: [string, [id: string, icon: typeof Gauge, label: string][]][] = [
  ["Monitor", [
    ["overview", Gauge, "Command Center"], ["map", MapIcon, "Live Map"], ["devices", Laptop, "Device Intelligence"], ["network", Radar, "Network Radar"],
    ["threats", ShieldAlert, "Threat Center"],
  ]],
  ["Endpoints", [
    ["android", Smartphone, "Android Security"], ["windows", AppWindow, "Windows Security"],
    ["apps", Shield, "Application Security"], ["firewall", Flame, "Firewall"],
    ["files", FileLock2, "Ransomware and Files"], ["privacy", Eye, "Privacy Guard"],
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

const PAGES = [...GROUPS.flatMap(([, items]) => items.map(([id, , title]) => ({ title, href: moduleHref(id) }))), { title: "Audit log", href: "/audit" }];

const REVEAL = "lg:opacity-0 lg:transition-opacity lg:group-focus-within:opacity-100 lg:group-hover:opacity-100";

function Nav({ onNavigate }: { onNavigate?: () => void }) {
  const path = usePathname().replace(/\/$/, "") || "/";
  const catalog = useCatalog();
  const built = new Set(catalog.data?.features.filter((f) => f.state !== "PLANNED").map((f) => f.module));
  return (
    <nav aria-label="Main" className="space-y-3 px-3 pb-6">
      {GROUPS.map(([group, items]) => (
        <div key={group}>
          <p className={cx("px-3 pb-1 text-xs whitespace-nowrap text-faint", REVEAL)}>{group}</p>
          <ul>
            {items.map(([id, Icon, label]) => {
              const href = moduleHref(id);
              const active = href === "/" ? path === "/" : path === href || path.startsWith(`${href}/`);
              const planned = catalog.data && id !== "map" && !built.has(id);
              return (
                <li key={id}>
                  <Link
                    href={href}
                    onClick={onNavigate}
                    aria-current={active ? "page" : undefined}
                    className={cx(
                      "flex min-h-9 items-center gap-4 rounded-md px-3 text-sm transition-colors",
                      active ? "bg-raised font-medium text-ink shadow-[inset_2px_0_0_var(--color-accent)]" : "text-soft hover:bg-raised hover:text-ink",
                    )}
                  >
                    <Icon size={18} aria-hidden className={cx("shrink-0", active ? "text-accent" : "text-faint")} />
                    <span className={cx("min-w-0 flex-1 truncate", REVEAL)}>{label}</span>
                    {planned && <span className={cx("text-xs text-faint", REVEAL)}>Planned</span>}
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
  const path = usePathname();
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
    <div className="lg:grid lg:min-h-screen lg:grid-cols-[4.25rem_minmax(0,1fr)]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-20 focus:m-2 focus:rounded-md focus:bg-raised focus:px-3 focus:py-2">
        Skip to content
      </a>
      <Chime />
      {/* A slim rail of icons. It opens over the page while the pointer or the keyboard is in it. */}
      <aside className="hidden lg:block">
        <div className="group fixed inset-y-0 left-0 z-20 w-17 overflow-x-hidden overflow-y-auto border-r border-line bg-panel transition-[width] duration-200 [scrollbar-width:none] focus-within:w-68 hover:w-68">
          <div className="w-68">
            <div className="flex h-14 items-center gap-4 px-5.5">
              <Shield size={22} className="shrink-0 text-accent" aria-hidden />
            </div>
            <Nav />
          </div>
        </div>
      </aside>
      <div className="min-w-0">
        <header className="sticky top-0 z-10 flex min-h-14 items-center gap-2 border-b border-line bg-base px-4 sm:px-6">
          <Button kind="quiet" className="-ml-2 px-3 lg:hidden" aria-expanded={menu} aria-controls="mobile-nav" aria-label="Menu" onClick={() => setMenu(!menu)}>
            {menu ? <X size={20} aria-hidden /> : <Menu size={20} aria-hidden />}
          </Button>
          <span className="lg:hidden"><Brand /></span><span className="hidden font-display font-semibold lg:block">SENTINEL X</span>
          <div className="ml-auto flex min-w-0 justify-center lg:flex-1"><AskBar pages={PAGES} /></div>
          <span role="status" className="flex items-center gap-2 text-sm text-soft">
            <Radio size={15} className={live ? "text-ok" : "text-warn"} aria-hidden /> <span className="sr-only sm:not-sr-only">{live ? "Live" : "Reconnecting"}</span>
          </span>
          <span className="hidden max-w-40 truncate border-l border-line pl-3 text-sm sm:block">{me.data.username}</span>
          <Button kind="quiet" className="px-3" aria-label="Sign out" title="Sign out" onClick={() => void signOut()}>
            <LogOut size={17} aria-hidden />
          </Button>
        </header>
        {menu && (
          <div id="mobile-nav" className="border-b border-line bg-panel pt-4 lg:hidden"><Nav onNavigate={() => setMenu(false)} /></div>
        )}
        <main id="main" className={path === "/" ? "" : "mx-auto max-w-[96rem] p-4 sm:p-6"}>{children}</main>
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
