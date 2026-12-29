"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Bell, CircleX, Hourglass, KeyRound, ShieldAlert, Wifi, WifiOff, type LucideIcon } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { api, type Notice, type Notices } from "@/lib/api";
import { ago, dateTime } from "@/lib/facts";
import { useNotices, useNow } from "@/lib/hooks";
import { noticeHref } from "@/lib/overview";
import { Button, cx, Dialog, ErrorNote, Loading } from "./ui";

const LOOK: Record<Notice["kind"], [LucideIcon, string]> = {
  found: [ShieldAlert, "text-bad"], decision: [Hourglass, "text-accent"], failed: [CircleX, "text-warn"], silent: [WifiOff, "text-faint"], sign_in: [KeyRound, "text-warn"], arrived: [Wifi, "text-warn"],
};

function List({ data, close }: { data: Notices; close: () => void }) {
  const now = useNow();
  if (!data.items.length) return <p className="text-soft">Nothing needs you right now. Findings, decisions that wait, new devices at home, silent devices and refused sign-ins appear here.</p>;
  return (
    <ul className="-mx-2 max-h-[60dvh] overflow-y-auto">
      {data.items.map((n) => {
        const [Icon, tone] = LOOK[n.kind];
        return (
          <li key={n.id}>
            <Link href={noticeHref(n)} onClick={close} className="flex gap-3 rounded-md px-2 py-3 transition-colors hover:bg-raised">
              <Icon size={17} className={cx("mt-1 shrink-0", n.level === "unusual" ? "text-warn" : tone)} aria-hidden />
              <span className="min-w-0 flex-1 break-words">
                <span className={cx(n.new && "font-medium")}>{n.title}</span>{n.new && <span className="ml-2 rounded-full bg-accent px-2 text-xs font-medium text-accent-ink">New</span>}
                <span className="block text-sm text-soft">{n.detail}</span>
              </span>
              <time dateTime={n.at} title={dateTime(n.at)} className="shrink-0 text-sm text-faint">{ago(n.at, now)}</time>
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

/** Opening it marks what it shows as seen. A finding stays until the owner has dealt with it. */
export function NoticeBell() {
  const client = useQueryClient(), notices = useNotices();
  // What was new when it opened stays marked while it is open.
  const [shown, setShown] = useState<Notices | null>(null), [open, setOpen] = useState(false);
  const seen = useMutation({ mutationFn: (as_of: string) => api("/notices/seen", "POST", { as_of }), onSuccess: () => client.invalidateQueries({ queryKey: ["notices"] }) });
  const fresh = notices.data?.new ?? 0;
  const show = () => { setShown(notices.data ?? null); setOpen(true); if (notices.data?.new) seen.mutate(notices.data.as_of); };
  const data = shown ?? notices.data;
  return (
    <>
      <Button className="relative bg-base/75 px-3!" aria-label={fresh ? `Notices, ${fresh} new` : "Notices"} onClick={show}>
        <Bell size={17} aria-hidden />
        {fresh > 0 && <span aria-hidden className="absolute -top-1 -right-1 grid min-w-5 place-items-center rounded-full bg-alarm px-1 text-xs leading-5 font-semibold text-white">{fresh > 99 ? "99+" : fresh}</span>}
      </Button>
      {open && (
        <Dialog title="Notices" onClose={() => { setOpen(false); setShown(null); }}>
          {data ? <List data={data} close={() => setOpen(false)} /> : notices.error ? <ErrorNote error={notices.error} /> : <Loading />}
          <ErrorNote error={seen.error} />
        </Dialog>
      )}
    </>
  );
}
