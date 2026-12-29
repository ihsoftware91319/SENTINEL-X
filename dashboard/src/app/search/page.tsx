"use client";

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { LEVEL } from "@/components/threats";
import { Empty, ErrorNote, Loading, PageHeader, Panel } from "@/components/ui";
import { api, type SearchResult } from "@/lib/api";
import { ago, dateTime } from "@/lib/facts";
import { useDevices, useNow } from "@/lib/hooks";
import { GROUP, hitHref } from "@/lib/overview";
import { deviceName } from "@/lib/scope";

const typed = () => { try { return decodeURIComponent(location.hash.slice(1)); } catch { return ""; } };

export default function SearchPage() {
  // The words stay behind the #, which a browser never sends anywhere, so no log holds them.
  const [text, setText] = useState(""), [wanted, setWanted] = useState("");
  const devices = useDevices(), now = useNow();
  useEffect(() => {
    const read = () => { setText(typed()); setWanted(typed().trim()); };
    read();
    window.addEventListener("hashchange", read);
    return () => window.removeEventListener("hashchange", read);
  }, []);
  useEffect(() => {
    const id = setTimeout(() => { setWanted(text.trim()); window.history.replaceState(null, "", text.trim() ? `#${encodeURIComponent(text.trim())}` : location.pathname); }, 300);
    return () => clearTimeout(id);
  }, [text]);
  const result = useQuery({
    queryKey: ["search", wanted], enabled: wanted.length >= 2, placeholderData: keepPreviousData,
    queryFn: () => api<SearchResult>("/search", "POST", { text: wanted }),
  });
  const name = (id: string | null) => { const d = devices.data?.find((x) => x.id === id); return d ? deviceName(d) : null; };
  const groups = wanted.length >= 2 ? result.data?.groups : undefined;
  return (
    <>
      <PageHeader title="Search">Finds words in findings, lists, changes, connections, decisions and the audit log. Every word must be in the record. Nothing leaves this computer.</PageHeader>
      <div className="px-4 sm:px-5">
        <label className="flex min-h-14 max-w-2xl items-center gap-3 rounded-full bg-raised px-5">
          <Search size={18} className="shrink-0 text-accent" aria-hidden /><span className="sr-only">Words to look for</span>
          <input autoFocus value={text} onChange={(e) => setText(e.target.value)} maxLength={200} autoComplete="off" placeholder="A program, an address, a file, a word"
            className="w-full min-w-0 bg-transparent text-lg text-ink outline-none placeholder:text-faint" />
        </label>
        <div className="mt-3"><ErrorNote error={result.error} /></div>
      </div>
      {wanted.length >= 2 && result.isPending && <Loading label="Searching" />}
      {groups?.length === 0 && !result.isFetching && <Empty title={`Nothing recorded holds “${wanted}”`}>Only what your devices reported is searched. Records are deleted after a while, so this does not prove that it never happened.</Empty>}
      <div className="mt-4 grid items-start gap-x-8 xl:grid-cols-2">
        {groups?.map((g) => (
          <Panel key={g.kind} title={`${GROUP[g.kind]} (${g.total})`} flush>
            <ul aria-label={GROUP[g.kind]}>
              {g.hits.map((h) => (
                <li key={`${h.kind}${h.id}`} className="border-t border-line first:border-t-0">
                  <Link href={hitHref(h)} className="block px-4 py-3 transition-colors hover:bg-panel sm:px-5">
                    <span className="flex justify-between gap-4"><span className="min-w-0 break-words">{h.title}{h.count > 1 && <span className="text-faint"> × {h.count}</span>}</span>
                      {h.at && <time dateTime={h.at} title={dateTime(h.at)} className="shrink-0 text-sm text-faint">{ago(h.at, now)}</time>}</span>
                    <span className="mt-0.5 line-clamp-2 text-sm break-words text-soft">{[h.level && LEVEL[h.level][0], name(h.device_id), h.detail].filter(Boolean).join(". ")}</span>
                  </Link>
                </li>
              ))}
            </ul>
            {g.total > g.hits.length && <p className="px-4 py-3 text-sm text-faint sm:px-5">The newest {g.hits.length} of {g.total} are shown. Add a word to narrow it down.</p>}
          </Panel>
        ))}
      </div>
      {result.data?.truncated && groups && <p className="px-5 py-4 text-sm text-warn">So much is recorded that only the newest part was searched.</p>}
    </>
  );
}
