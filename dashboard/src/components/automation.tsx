"use client";

import Link from "next/link";
import type { Device } from "@/lib/api";
import { useActions, useMe } from "@/lib/hooks";
import { ActionList } from "./actions";
import { Empty, ErrorNote, Loading, Panel } from "./ui";

export function AutomationCenter({ devices }: { devices: Device[] }) {
  const me = useMe();
  const actions = useActions();
  if (actions.isPending) return <Loading />;
  if (!actions.data) return <ErrorNote error={actions.error} />;
  const owner = me.data?.role === "owner";
  const { waiting, blocks, history } = actions.data;
  const list = (items: typeof waiting) => <ActionList items={items} devices={devices} owner={owner} />;
  return (
    <div className="space-y-5">
      <Panel title="Waiting for your decision" flush>
        {waiting.length > 0 ? list(waiting) : <Empty title="Nothing is waiting">Changes you ask for, and those a policy suggests, wait here until you approve or decline them.</Empty>}
      </Panel>
      {blocks.length > 0 && <Panel title="Blocks in place" flush>{list(blocks)}</Panel>}
      <p className="px-4 text-soft sm:px-5">What may be prepared or done for you is set in the <Link href="/policies" className="text-accent underline underline-offset-4">Policy Editor</Link>.</p>
      {history.length > 0 && <Panel title="Earlier" flush>{list(history)}</Panel>}
    </div>
  );
}
