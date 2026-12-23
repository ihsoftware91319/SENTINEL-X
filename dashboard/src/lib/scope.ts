"use client";

import { useQueries } from "@tanstack/react-query";
import { useMemo } from "react";
import { api, type ChangePage, type ConnectionHistory, type Device, type Inventory, type SecurityEvent } from "./api";
import { CHANGES } from "./ask";
import { radar, type Program } from "./radar";

export const isComputer = (d: Device) => d.platform !== "android";
/** Phones often report the maker inside the name. The model alone says enough here. */
export const deviceName = (d: Device) => (d.model && d.name.includes(d.model) ? d.model : d.name);

export interface Links { device: Device; programs: Program[] | null; at: string | null; error: unknown; loading: boolean }

/** The programs of every device and who they are connected to, from the newest list each one sent. */
export function useLinks(devices: Device[], events: SecurityEvent[]): Links[] {
  const results = useQueries({
    queries: devices.map((d) => ({
      queryKey: ["inventory", d.id, "connections"], enabled: isComputer(d),
      queryFn: () => api<Inventory | null>(`/devices/${d.id}/inventory/connections`),
    })),
  });
  // The results are a new array on every render, so the lists inside them decide.
  const key = results.map((r) => `${r.dataUpdatedAt}:${r.errorUpdatedAt}`).join();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  return useMemo(() => devices.map((device, n) => {
    const r = results[n]!;
    const inv = r.data;
    return {
      device, at: inv?.collected_at ?? null, error: inv ? null : r.error, loading: isComputer(device) && r.isPending,
      programs: inv?.collected_at ? radar(inv.items, events.filter((e) => e.device_id === device.id)).programs : null,
    };
  }), [devices, events, key]);
}

export const useProcesses = (devices: Device[], enabled = true) => useQueries({
  queries: devices.map((d) => ({
    queryKey: ["inventory", d.id, "processes"], enabled: enabled && isComputer(d),
    queryFn: () => api<Inventory | null>(`/devices/${d.id}/inventory/processes`),
  })),
});

export const useHistories = (devices: Device[], minutes: number) => useQueries({
  queries: devices.map((d) => ({
    queryKey: ["connection-history", d.id, minutes], enabled: isComputer(d), refetchInterval: 60_000,
    queryFn: () => api<ConnectionHistory>(`/devices/${d.id}/connection-history?minutes=${minutes}`),
  })),
});

export const useRecentChanges = (devices: Device[], enabled: boolean) => useQueries({
  queries: devices.map((d) => ({
    queryKey: ["changes", d.id, "recent"], enabled: enabled && isComputer(d),
    queryFn: () => api<ChangePage>(`/devices/${d.id}/changes?limit=${CHANGES}`),
  })),
});
