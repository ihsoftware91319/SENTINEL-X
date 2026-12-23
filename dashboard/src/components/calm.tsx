"use client";

import { useEffect, useState } from "react";
import { ago } from "@/lib/facts";

/** The quiet full screen. Any key or touch ends it, and so does anything new that needs the owner. */
export function Calm({ headline, waiting, checked, leave }: { headline: string; waiting: number; checked: number; leave: () => void }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 5_000);
    const key = (e: KeyboardEvent) => { e.preventDefault(); e.stopPropagation(); leave(); };
    window.addEventListener("keydown", key, { capture: true });
    let open = document.fullscreenElement !== null;
    const screen = () => { if (document.fullscreenElement) open = true; else if (open) leave(); };
    document.addEventListener("fullscreenchange", screen);
    // Refused on some devices. Then the page fills the window instead, and the screen may turn off.
    document.documentElement.requestFullscreen?.().catch(() => undefined);
    let lock: WakeLockSentinel | undefined, gone = false;
    navigator.wakeLock?.request("screen").then((l) => { if (gone) void l.release(); else lock = l; }).catch(() => undefined);
    return () => {
      gone = true;
      clearInterval(id);
      window.removeEventListener("keydown", key, { capture: true });
      document.removeEventListener("fullscreenchange", screen);
      void lock?.release();
      if (document.fullscreenElement) void document.exitFullscreen().catch(() => undefined);
    };
  }, [leave]);
  return (
    <button type="button" autoFocus onClick={leave} aria-label="Leave calm mode" className="absolute inset-0 cursor-none text-left outline-none">
      <span className="absolute bottom-10 left-10 block max-sm:bottom-6 max-sm:left-6">
        <span className="block font-display text-6xl font-semibold tabular-nums max-sm:text-4xl">{new Date(now).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}</span>
        <span className="mt-2 block text-lg text-soft">{waiting === 0 ? headline : `Nothing new. ${waiting} ${waiting === 1 ? "thing was" : "things were"} already waiting for you.`}</span>
        <span className="block text-sm text-faint">Last answer {ago(new Date(checked).toISOString(), now).toLowerCase()}. Press any key or touch the screen to go back.</span>
      </span>
    </button>
  );
}
