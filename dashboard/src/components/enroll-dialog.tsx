"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, Copy } from "lucide-react";
import { useEffect, useState } from "react";
import { api, type CodeStatus, type Device, type IssuedCode, type SystemInfo } from "@/lib/api";
import { useNow } from "@/lib/hooks";
import { Button, Dialog, ErrorNote } from "./ui";

export function Command({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard access can be refused; the text stays selectable.
    }
  };
  return (
    <div className="flex items-center gap-2 rounded-md border border-line bg-base py-1 pr-1 pl-3">
      <code className="min-w-0 flex-1 py-2 font-mono text-sm break-all">{text}</code>
      <Button kind="quiet" className="shrink-0 px-3" onClick={() => void copy()} aria-label={copied ? "Copied" : "Copy command"}>
        {copied ? <CheckCircle2 size={16} className="text-ok" aria-hidden /> : <Copy size={16} aria-hidden />}
      </Button>
    </div>
  );
}

export function EnrollDialog({ onClose }: { onClose: () => void }) {
  const issue = useMutation({ mutationFn: () => api<IssuedCode>("/enrollment/codes", "POST") });
  const { mutate } = issue;
  useEffect(() => mutate(), [mutate]);
  const now = useNow(1000);
  const status = useQuery({
    queryKey: ["code", issue.data?.id],
    queryFn: () => api<CodeStatus>(`/enrollment/codes/${issue.data?.id}`),
    enabled: !!issue.data,
    refetchInterval: (q) => (q.state.data?.state === "waiting" || !q.state.data ? 2000 : false),
  });
  const system = useQuery({ queryKey: ["system"], queryFn: () => api<SystemInfo>("/system") });
  const pin = system.data?.tls_fingerprint;
  const phone = system.data?.phone_address && system.data.phone_fingerprint
    ? { address: system.data.phone_address, pin: system.data.phone_fingerprint }
    : pin ? { address: location.host, pin } : null;
  const deviceId = status.data?.device_id;
  const device = useQuery({
    queryKey: ["devices", deviceId],
    queryFn: () => api<Device>(`/devices/${deviceId}`),
    enabled: !!deviceId,
  });
  const left = issue.data ? Math.max(0, Math.round((Date.parse(issue.data.expires_at) - now) / 1000)) : 0;

  let content;
  if (issue.error) {
    content = <><ErrorNote error={issue.error} /><Button className="mt-4" onClick={() => mutate()}>Try again</Button></>;
  } else if (!issue.data) {
    content = <p role="status" className="text-soft">Creating a code…</p>;
  } else if (status.data?.state === "used") {
    content = (
      <div role="status">
        <p className="flex items-center gap-2 font-medium">
          <CheckCircle2 size={18} className="text-ok" aria-hidden /> {device.data?.name ?? "The device"} is enrolled
        </p>
        <p className="mt-2 text-soft">Check that this key fingerprint belongs to the device you just enrolled. If you did not do this, revoke it now.</p>
        <p className="mt-2 font-mono text-sm break-all">{device.data?.key_fingerprint}</p>
        {device.data && device.data.platform !== "android" && (
          <>
            <p className="mt-4 mb-2 text-soft">Then start reporting on that computer:</p>
            <Command text="sentinel-agent run" />
            {device.data.platform === "windows" && (
              <>
                <p className="mt-4 mb-2 text-soft">Or have it start by itself, without a window, each time you sign in:</p>
                <Command text="sentinel-agent autostart on" />
              </>
            )}
          </>
        )}
        <Button kind="primary" className="mt-5" onClick={onClose}>Done</Button>
      </div>
    );
  } else if (status.data?.state === "expired" || left === 0) {
    content = (
      <>
        <p>This code has expired. No device was enrolled with it.</p>
        <Button kind="primary" className="mt-4" onClick={() => mutate()}>Create a new code</Button>
      </>
    );
  } else {
    content = (
      <>
        <h3 className="font-medium">Windows or Linux</h3>
        <p className="mt-1 text-soft">Install the agent on that computer and run:</p>
        <div className="mt-2"><Command text={`sentinel-agent enroll --server ${location.origin} --code ${issue.data.code}${pin ? " --ca tls-cert.pem" : ""}`} /></div>
        <h3 className="mt-5 font-medium">Android</h3>
        {phone ? (
          <div className="mt-1 text-soft">
            <p>In the SENTINEL X app, open Laptop and connect to <span className="font-mono text-sm break-all text-ink">{phone.address}</span>. Continue only if it shows this fingerprint:</p>
            <p className="mt-2 rounded-md border border-line bg-base px-3 py-2 font-mono text-sm text-ink">{phone.pin.match(/.{4}/g)?.join(" ")}</p>
            <p className="mt-2">Then enter the code <span className="font-mono text-ink">{issue.data.code}</span>.</p>
          </div>
        ) : (
          <div className="mt-1 text-soft">
            <p>The app protects the phone without this.</p>
            {system.data?.phone_problem ? (
              <p className="mt-2 text-ink">Phones cannot connect right now: {system.data.phone_problem}. The computer tries again by itself.</p>
            ) : (
              <>
                <p className="mt-2">To see the phone here, stop the backend with Ctrl+C, start it like this and come back:</p>
                <div className="mt-2"><Command text="bash scripts/start.sh --phone" /></div>
              </>
            )}
          </div>
        )}
        <p className="mt-5 text-sm text-soft" role="timer">
          Waiting for the device. The code works once and expires in {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}.
        </p>
        <p className="mt-4 border-t border-line pt-4 text-sm text-faint">
          {pin
            ? "Copy tls-cert.pem from the backend's data folder to that computer first. Never copy tls-key.pem."
            : "This works on the backend's own computer. For others, turn on TLS first."}
        </p>
      </>
    );
  }
  return <Dialog title="Enroll a device" onClose={onClose}>{content}</Dialog>;
}
