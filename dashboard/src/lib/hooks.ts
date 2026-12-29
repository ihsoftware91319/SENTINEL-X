"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, type Actions, type Catalog, type Detection, type Device, type EventPage, type Notices, type User } from "./api";

export const useMe = () => useQuery({ queryKey: ["me"], queryFn: () => api<User>("/auth/me") });

// The interval is a safety net: presence changes with time even when no event arrives.
export const useDevices = () =>
  useQuery({ queryKey: ["devices"], queryFn: () => api<Device[]>("/devices"), refetchInterval: 20_000 });

export const useDetection = () =>
  useQuery({ queryKey: ["events", "detection"], queryFn: () => api<Detection>("/detection"), refetchInterval: 60_000 });

/** The newest events that still wait for a verdict. */
export const useOpenEvents = () =>
  useQuery({ queryKey: ["events", "newest"], queryFn: () => api<EventPage>("/events?limit=200"), refetchInterval: 60_000 });

export const useActions = () =>
  useQuery({ queryKey: ["actions"], queryFn: () => api<Actions>("/actions"), refetchInterval: 20_000 });

export const useNotices = () =>
  useQuery({ queryKey: ["notices"], queryFn: () => api<Notices>("/notices"), refetchInterval: 60_000 });

export const useCatalog = () =>
  useQuery({ queryKey: ["catalog"], queryFn: () => api<Catalog>("/catalog"), staleTime: Infinity });

/** Refetch when the backend announces a change. Returns whether the socket is open. */
export function useLive(enabled: boolean): boolean {
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!enabled) return;
    let socket: WebSocket | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let attempts = 0;
    let stopped = false;
    const connect = () => {
      const scheme = location.protocol === "https:" ? "wss" : "ws";
      socket = new WebSocket(`${scheme}://${location.host}/api/v1/live`);
      socket.onopen = () => {
        attempts = 0;
        setOpen(true);
      };
      socket.onmessage = (m) => {
        const { topic } = JSON.parse(m.data as string) as { topic: string };
        if (topic === "ping") return;
        if (topic === "devices") {
          void client.invalidateQueries({ queryKey: ["devices"] });
          void client.invalidateQueries({ queryKey: ["history"] });
        }
        if (topic === "inventory") {
          void client.invalidateQueries({ queryKey: ["inventory"] });
          void client.invalidateQueries({ queryKey: ["changes"] });
          void client.invalidateQueries({ queryKey: ["home"] });
          void client.invalidateQueries({ queryKey: ["notices"] });
          void client.invalidateQueries({ queryKey: ["activity"] });
          return;
        }
        if (topic === "intel") {
          void client.invalidateQueries({ queryKey: ["intel"] });
          return;
        }
        if (topic === "analyst") void client.invalidateQueries({ queryKey: ["analyst", "answers"] });
        if (topic === "actions") {
          void client.invalidateQueries({ queryKey: ["actions"] });
          void client.invalidateQueries({ queryKey: ["policies"] });
        }
        if (topic === "vault") void client.invalidateQueries({ queryKey: ["vault"] });
        if (topic === "events") void client.invalidateQueries({ queryKey: ["events"] });
        // A report every few seconds changes neither of these two.
        if (topic !== "devices") {
          void client.invalidateQueries({ queryKey: ["notices"] });
          void client.invalidateQueries({ queryKey: ["activity"] });
        }
        void client.invalidateQueries({ queryKey: ["audit"] });
      };
      socket.onclose = () => {
        setOpen(false);
        if (stopped) return;
        // A refused handshake has no useful close code, so always recheck the session.
        void client.invalidateQueries({ queryKey: ["me"] });
        timer = setTimeout(connect, Math.min(30_000, 1000 * 2 ** attempts++));
      };
    };
    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      socket?.close();
    };
  }, [enabled, client]);
  return open;
}

/** Re-render on a timer so relative times stay true. */
export function useNow(everyMs = 10_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), everyMs);
    return () => clearInterval(id);
  }, [everyMs]);
  return now;
}
