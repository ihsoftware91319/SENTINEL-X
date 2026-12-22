"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { EnrollDialog } from "@/components/enroll-dialog";
import { Button, Dialog, Empty, ErrorNote, Field, Loading, PageHeader, Panel, PresenceLabel } from "@/components/ui";
import { api, type Device } from "@/lib/api";
import { dateTime, PLATFORM_TEXT } from "@/lib/facts";
import { useDevices } from "@/lib/hooks";

type Action = { kind: "rename" | "revoke" | "delete"; device: Device };

function ActionDialog({ action: { kind, device }, onClose }: { action: Action; onClose: () => void }) {
  const client = useQueryClient();
  const run = useMutation({
    mutationFn: (value: string) =>
      kind === "rename"
        ? api(`/devices/${device.id}`, "PATCH", { name: value })
        : api(`/devices/${device.id}/${kind}`, "POST", { password: value }),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["devices"] });
      onClose();
    },
  });
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    run.mutate(String(new FormData(e.currentTarget).get("value")));
  };
  const text = {
    rename: { title: "Rename device", button: "Save name", body: null },
    revoke: {
      title: `Revoke ${device.name}?`, button: "Revoke device",
      body: "Its key stops working immediately and cannot be restored. To use the device again you must enroll it again. Its history stays until you delete it.",
    },
    delete: {
      title: `Delete ${device.name}?`, button: "Delete device and data",
      body: "This erases every reading and capability report from this device. It cannot be undone. Entries in the audit log remain.",
    },
  }[kind];
  return (
    <Dialog title={text.title} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        {text.body && <p className="text-soft">{text.body}</p>}
        {kind === "rename"
          ? <Field label="Name" name="value" defaultValue={device.name} required maxLength={80} />
          : <Field label="Your password" name="value" type="password" required autoComplete="current-password" hint="Asked again because this cannot be undone." />}
        <ErrorNote error={run.error} />
        <div className="flex flex-wrap gap-2">
          <Button type="submit" kind={kind === "rename" ? "primary" : "danger"} busy={run.isPending}>{text.button}</Button>
          <Button kind="quiet" onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  );
}

export default function Manager() {
  const { data, error, isPending } = useDevices();
  const [enrolling, setEnrolling] = useState(false);
  const [action, setAction] = useState<Action | null>(null);
  if (isPending) return <Loading />;
  if (!data) return <ErrorNote error={error} />;
  return (
    <>
      <PageHeader title="Device Manager" action={<Button kind="primary" onClick={() => setEnrolling(true)}>Enroll a device</Button>}>
        Enroll only devices you own or are authorised to manage.
      </PageHeader>
      <Panel title="Enrolled devices" flush>
        {data.length === 0 ? <Empty title="No devices">Create a one-time code to enroll the first one.</Empty> : (
          <ul>
            {data.map((d) => (
              <li key={d.id} className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
                <div className="min-w-0">
                  <p className="font-medium break-words">{d.name}</p>
                  <p className="text-sm text-soft">{PLATFORM_TEXT[d.platform]}, enrolled {dateTime(d.enrolled_at)}</p>
                  <PresenceLabel value={d.presence} />
                </div>
                <div className="flex gap-2">
                  {d.status === "active" ? (
                    <>
                      <Button aria-label={`Rename ${d.name}`} onClick={() => setAction({ kind: "rename", device: d })}>Rename</Button>
                      <Button aria-label={`Revoke ${d.name}`} kind="danger" onClick={() => setAction({ kind: "revoke", device: d })}>Revoke</Button>
                    </>
                  ) : <Button aria-label={`Delete ${d.name} and its data`} kind="danger" onClick={() => setAction({ kind: "delete", device: d })}>Delete data</Button>}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      {enrolling && <EnrollDialog onClose={() => setEnrolling(false)} />}
      {action && <ActionDialog action={action} onClose={() => setAction(null)} />}
    </>
  );
}
