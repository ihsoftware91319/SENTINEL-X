"use client";

import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { LayoutGrid, LogOut, Radio, Shield, X } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { api, ApiError } from "@/lib/api";
import { useCatalog, useLive, useMe } from "@/lib/hooks";
import { moduleHref, PAGES, spotOf, SPOTS, type Spot } from "@/lib/places";
import { placeHref } from "@/lib/space";
import { AskBar } from "./ask-bar";
import { NoticeBell } from "./notices";
import { Chime } from "./sound";
import { Button, cx, ErrorNote } from "./ui";

/** Modules without a single built feature. Their pages say what they will do. */
function usePlanned() {
  const catalog = useCatalog();
  const built = new Set(catalog.data?.features.filter((f) => f.state !== "PLANNED").map((f) => f.module));
  const own = new Set(catalog.data?.modules.map((m) => m.id));
  return (id: string) => own.has(id) && !built.has(id);
}

/** Every page by name, on one screen. */
function Rooms({ close }: { close: () => void }) {
  const ref = useRef<HTMLDialogElement>(null), planned = usePlanned();
  const path = usePathname().replace(/\/$/, "") || "/";
  useEffect(() => { if (!ref.current?.open) ref.current?.showModal(); }, []);
  const link = "block min-h-11 py-2 text-lg leading-snug transition-colors hover:text-accent";
  return (
    <dialog ref={ref} aria-label="All rooms" onClose={close} onClick={(e) => { if ((e.target as Element).closest("a")) ref.current?.close(); }}
      className="m-0 h-dvh max-h-none w-screen max-w-none bg-base p-5 text-ink sm:p-10">
      <div className="mx-auto max-w-7xl">
        <div className="mb-8 flex items-center justify-between gap-4">
          <h2 className="text-2xl font-semibold sm:text-4xl">All rooms</h2>
          <Button className="px-3" aria-label="Close" onClick={() => ref.current?.close()}><X size={18} aria-hidden /></Button>
        </div>
        <nav aria-label="Main" className="grid gap-x-10 gap-y-8 sm:grid-cols-2 lg:grid-cols-4">
          <div className="sm:col-span-2 lg:col-span-4"><Link href="/" aria-current={path === "/" ? "page" : undefined} className={link}>Command Center</Link></div>
          {SPOTS.map((s) => (
            <div key={s.id}>
              <p className="border-b border-line pb-1 text-accent">{s.name}</p>
              <ul className="pt-1">
                {s.rooms.map((r) => {
                  const href = moduleHref(r.id);
                  return <li key={r.id}><Link href={href} aria-current={path === href ? "page" : undefined} className={cx(link, path === href && "text-accent")}>{r.title}{planned(r.id) && <span className="block text-sm text-faint">Planned</span>}</Link></li>;
                })}
              </ul>
            </div>
          ))}
        </nav>
      </div>
    </dialog>
  );
}

/** The line at the bottom: the whole island, and one stop for each landmark. */
function Horizon() {
  const path = usePathname().replace(/\/$/, "") || "/", query = useSearchParams();
  const [rooms, setRooms] = useState(false);
  const line = useRef<HTMLUListElement>(null);
  const home = path === "/", here = home ? (query.get("device") ? null : query.get("spot") ?? "") : spotOf(path)?.id ?? null;
  useEffect(() => {
    const ul = line.current, stop = ul?.querySelector<HTMLElement>("[aria-current]");
    if (ul && stop) ul.scrollTo({ left: stop.offsetLeft - (ul.clientWidth - stop.offsetWidth) / 2 });
  }, [here]);
  const stop = (id: string, name: string) => {
    const href = placeHref(id ? { spot: id } : {});
    // On the island only the place changes, so nothing has to be loaded and the camera can fly.
    const fly = (e: MouseEvent) => { if (!home || e.ctrlKey || e.metaKey || e.shiftKey) return; e.preventDefault(); if (href !== `${location.pathname}${location.search}`) window.history.pushState(null, "", href); };
    return <li key={id} className="shrink-0"><Link href={href} prefetch={false} onClick={fly} aria-current={here === id ? "location" : undefined} className="stop">{name}</Link></li>;
  };
  return (
    <div className="shade-foot pointer-events-none fixed inset-x-0 bottom-0 z-20 pt-8 *:pointer-events-auto">
      <div className="mx-auto flex max-w-6xl items-center gap-2 px-3 pb-3 sm:px-5">
        <nav aria-label="Island" className="min-w-0 flex-1">
          <ul ref={line} className="relative flex overflow-x-auto pt-1 [scrollbar-width:none] lg:justify-center">{stop("", "Whole island")}{SPOTS.map((s) => stop(s.id, s.name))}</ul>
        </nav>
        <Button className="shrink-0 max-sm:px-3" aria-label="All rooms" onClick={() => setRooms(true)}><LayoutGrid size={17} aria-hidden /> <span className="max-sm:hidden">All rooms</span></Button>
      </div>
      {rooms && <Rooms close={() => setRooms(false)} />}
    </div>
  );
}

/** The pages of one landmark next to each other. */
export function SpotRooms({ spot, path }: { spot: Spot; path: string }) {
  return spot.rooms.length > 1 && spot.rooms.map((r) => {
    const href = moduleHref(r.id), on = path === href || path.startsWith(`${href}/`);
    return <Link key={r.id} href={href} aria-current={on ? "page" : undefined} className={cx("flex min-h-10 items-center rounded-full px-4 transition-colors", on ? "bg-ink font-medium text-(--color-base)" : "bg-base/60 hover:bg-base")}>{r.title}</Link>;
  });
}

/** Where a page is: its landmark, and the other pages in it. */
function Landmark({ path }: { path: string }) {
  const spot = spotOf(path);
  if (!spot) return null;
  const clean = path.replace(/\/$/, "");
  return (
    <>
      <div aria-hidden className="landmark absolute inset-x-0 top-0 -z-10 h-[26rem] bg-cover bg-[70%_center]" style={{ backgroundImage: `linear-gradient(90deg, rgb(6 47 60 / 0.92) 0, rgb(6 47 60 / 0.72) 45%, rgb(6 47 60 / 0.1)), url(/island/${spot.id}.webp)` }} />
      <nav aria-label={spot.name} className="mb-5 flex items-center gap-1 overflow-x-auto px-1 [scrollbar-width:none] *:shrink-0 sm:px-2">
        <Link href={placeHref({ spot: spot.id })} className="flex min-h-10 items-center rounded-full px-3 text-accent hover:bg-base/50">{spot.name}</Link>
        <SpotRooms spot={spot} path={clean} />
      </nav>
    </>
  );
}

function Brand() {
  return (
    <span className="flex items-center gap-2 font-display text-sm font-semibold">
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
  // These two draw their own picture over the whole window.
  const full = ["", "/m/forensics"].includes(path.replace(/\/$/, ""));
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
    <>
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-40 focus:m-2 focus:rounded-full focus:bg-raised focus:px-4 focus:py-2">
        Skip to content
      </a>
      <Chime />
      <header className="pointer-events-none absolute inset-x-0 top-0 z-20 flex items-center gap-2 p-3 *:pointer-events-auto sm:p-5">
        <Link href="/" className="mr-auto flex min-h-10 items-center rounded-full bg-base/75 px-4"><Brand /></Link>
        <AskBar pages={PAGES} />
        <NoticeBell />
        <span role="status" className="flex min-h-10 items-center gap-2 rounded-full bg-base/75 px-3 sm:px-4">
          <Radio size={16} className={live ? "text-ok" : "text-warn"} aria-hidden /> <span className="sr-only sm:not-sr-only">{live ? "Live" : "Reconnecting"}</span>
        </span>
        <Button className="bg-base/75 px-3! sm:px-4!" aria-label="Sign out" title={`Sign out ${me.data.username}`} onClick={() => void signOut()}>
          <span className="max-w-32 truncate max-lg:hidden" aria-hidden>{me.data.username}</span> <LogOut size={17} aria-hidden />
        </Button>
      </header>
      {full ? <main id="main">{children}</main> : (
        <main id="main" className="relative isolate mx-auto min-h-dvh max-w-[90rem] overflow-x-clip px-1 pt-24 pb-36 sm:px-6 sm:pt-36">
          <Landmark path={path} />{children}
        </main>
      )}
      <Suspense><Horizon /></Suspense>
    </>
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
