"use client";

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Pause, Play } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";
import { Entry } from "@/components/forensics";
import { Button, cx, Empty, ErrorNote, Loading, PageHeader, Panel } from "@/components/ui";
import { api, type Device, type Timeline, type TimelineKind } from "@/lib/api";
import { useDevices } from "@/lib/hooks";
import { KINDS } from "@/lib/wake";

const NO_DEVICES: Device[] = [], MOST = 200;

/** The same records as the timeline, but only the last day, and new ones come in while you look. */
export default function Activity() {
  const devices = useDevices();
  const [kinds, setKinds] = useState<ReadonlySet<TimelineKind>>(new Set(KINDS.map(([k]) => k))), [paused, setPaused] = useState(false), [open, setOpen] = useState<string | null>(null);
  const [since] = useState(() => Date.now());
  const feed = useQuery({
    queryKey: ["activity"], enabled: !paused, refetchInterval: paused ? false : 15_000, placeholderData: keepPreviousData,
    queryFn: () => { const now = Date.now(); return api<Timeline>(`/timeline?start=${encodeURIComponent(new Date(now - 86_400_000).toISOString())}&end=${encodeURIComponent(new Date(now).toISOString())}`); },
  });
  const shown = useMemo(() => (feed.data?.entries ?? []).filter((e) => kinds.has(e.kind)), [feed.data, kinds]);
  const fresh = shown.filter((e) => Date.parse(e.at) > since), older = shown.filter((e) => Date.parse(e.at) <= since).slice(0, MOST);
  const list = (rows: typeof shown, label: string) => (
    <ol aria-label={label} className="px-4 sm:px-5">{rows.map((e) => <Entry key={e.id} e={e} devices={devices.data ?? NO_DEVICES} open={open === e.id} choose={() => setOpen(open === e.id ? null : e.id)} />)}</ol>
  );
  return (
    <>
      <PageHeader title="Live Activity" action={<Button aria-pressed={paused} onClick={() => setPaused(!paused)}>{paused ? <><Play size={16} aria-hidden /> Go on</> : <><Pause size={16} aria-hidden /> Hold still</>}</Button>}>
        What your devices and SENTINEL X record, as it arrives. It covers the last 24 hours.
      </PageHeader>
      <div role="group" aria-label="What to show" className="flex flex-wrap gap-2 px-4 sm:px-5">
        {KINDS.map(([k, name]) => { const on = kinds.has(k); return <Button key={k} aria-pressed={on} className={cx("px-4", on ? "bg-ink! text-(--color-base)!" : "opacity-80")} onClick={() => setKinds(new Set(KINDS.map(([x]) => x).filter((x) => (x === k ? !on : kinds.has(x)))))}>{name} {feed.data?.entries.filter((e) => e.kind === k).length ?? 0}</Button>; })}
      </div>
      <p role="status" className="px-4 pt-4 text-soft sm:px-5">{paused ? "Held still. New records are kept and appear when you go on." : fresh.length ? `${fresh.length} new since you opened this page.` : "Waiting for something new. A quiet day is normal."}</p>
      <div className="px-5 pt-2"><ErrorNote error={feed.error} /></div>
      {feed.isPending && !paused && <Loading />}
      {fresh.length > 0 && <Panel title="Since you opened this page" flush>{list(fresh, "New")}</Panel>}
      {feed.data && <Panel title="Earlier" flush>{older.length ? list(older, "Earlier") : <Empty title="Nothing else in the last 24 hours">That is no proof that nothing happened. What was checked is in the Threat Center.</Empty>}</Panel>}
      <p className="px-5 py-5 text-sm text-soft">Running programs and connections change all the time and are not listed here. For days before today, open the <Link href="/m/forensics" className="text-accent underline underline-offset-4">timeline</Link>.</p>
    </>
  );
}
