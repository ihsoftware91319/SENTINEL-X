"use client";

import { Volume2, VolumeX } from "lucide-react";
import { useEffect, useRef } from "react";
import { waitingKeys } from "@/lib/calm";
import { situation } from "@/lib/facts";
import { useActions, useDetection, useDevices, useOpenEvents } from "@/lib/hooks";
import { chime, setSound, useSound } from "@/lib/sound";
import { Button } from "./ui";

/** On every page: sounds when something new waits for the owner. */
export function Chime() {
  const devices = useDevices(), detection = useDetection(), actions = useActions(), newest = useOpenEvents();
  const seen = useRef<Set<string> | null>(null);
  useEffect(() => {
    // Everything has to be loaded once, or the first answers would all count as new.
    if (!devices.data || !detection.data || !actions.data || !newest.data) return;
    const active = devices.data.filter((d) => d.status === "active");
    const keys = waitingKeys(situation(active, detection.data, actions.data), newest.data.items, actions.data);
    if (seen.current && keys.some((k) => !seen.current!.has(k))) chime();
    seen.current = new Set([...(seen.current ?? []), ...keys]);
  }, [devices.data, detection.data, actions.data, newest.data]);
  return null;
}

export function SoundToggle({ compact }: { compact?: boolean }) {
  const on = useSound(), Icon = on ? Volume2 : VolumeX;
  return (
    <Button className={compact ? "size-12 bg-base/75! p-0!" : ""} aria-pressed={on} aria-label="Sounds" title={on ? "Sounds are on" : "Sounds are off"} onClick={() => setSound(!on)}>
      <Icon size={17} aria-hidden /> {!compact && (on ? "Turn sounds off" : "Turn sounds on")}
    </Button>
  );
}
