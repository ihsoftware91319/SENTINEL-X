"use client";

import { useInfiniteQuery, useMutation } from "@tanstack/react-query";
import { CheckCircle2, ShieldAlert } from "lucide-react";
import { AuditList } from "@/components/audit-list";
import { Button, ErrorNote, Loading, PageHeader, Panel } from "@/components/ui";
import { api, type AuditPage, type AuditVerification } from "@/lib/api";

export default function Audit() {
  const log = useInfiniteQuery({
    queryKey: ["audit", "all"],
    queryFn: ({ pageParam }) => api<AuditPage>(`/audit?limit=50${pageParam ? `&before=${pageParam}` : ""}`),
    initialPageParam: null as number | null,
    getNextPageParam: (last) => last.next_before,
  });
  const verify = useMutation({ mutationFn: () => api<AuditVerification>("/audit/verify") });
  return (
    <>
      <PageHeader title="Audit log" action={<Button busy={verify.isPending} onClick={() => verify.mutate()}>Verify log</Button>}>
        Every sign-in, enrollment and change. Entries are chained, so editing or removing one is detectable.
      </PageHeader>
      <div role="status" className="mb-4 empty:hidden">
        {verify.data && (
          <p className="flex items-center gap-2">
            {verify.data.ok
              ? <><CheckCircle2 size={18} className="text-ok" aria-hidden /> Log intact. {verify.data.entries} entries checked.</>
              : <><ShieldAlert size={18} className="text-bad" aria-hidden /> Log damaged at entry {verify.data.broken_at}. {verify.data.reason}.</>}
          </p>
        )}
        <ErrorNote error={verify.error} />
      </div>
      <Panel title="Entries" flush>
        {log.isPending ? <Loading /> : <AuditList items={log.data?.pages.flatMap((p) => p.items) ?? []} />}
        {log.error && <div className="p-5"><ErrorNote error={log.error} /></div>}
      </Panel>
      {log.hasNextPage && <Button className="mt-4" busy={log.isFetchingNextPage} onClick={() => void log.fetchNextPage()}>Load older entries</Button>}
    </>
  );
}
