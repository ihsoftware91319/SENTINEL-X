"use client";

import { useEffect, useRef, useState } from "react";
import type { Mark, Wake } from "@/lib/wake";
import type { Inset } from "@/lib/world";
import type { Voyage as Engine } from "@/lib/voyage";

/** The picture of the timeline. The strip and the list hold the same facts, so it is hidden from screen readers. */
export function Voyage({ wake, at, chosen, inset, pick, sail }: { wake: Wake; at: number | null; chosen: string | null; inset: Inset; pick: (m: Mark) => void; sail: (t: number) => void }) {
  const host = useRef<HTMLDivElement>(null), engine = useRef<Engine | null>(null), latest = useRef({ wake, at, chosen, inset, pick, sail });
  const [missing, setMissing] = useState(false);
  useEffect(() => {
    latest.current = { wake, at, chosen, inset, pick, sail };
    engine.current?.set(wake, at, chosen);
  }, [wake, at, chosen, inset, pick, sail]);
  const fit = () => {
    const { width, height } = host.current?.getBoundingClientRect() ?? {};
    if (width && height) engine.current?.resize(width, height, latest.current.inset);
  };
  useEffect(() => {
    let gone = false;
    const give = () => { engine.current?.destroy(); engine.current = null; setMissing(true); };
    void Promise.all([import("@/lib/voyage"), import("@/lib/world")]).then(([{ Voyage: Build }, { hasWebGL }]) => {
      if (gone) return;
      if (!hasWebGL()) return give();
      try { engine.current = new Build(host.current!, (m) => latest.current.pick(m), (t) => latest.current.sail(t), give); } catch { return give(); }
      const now = latest.current;
      fit();
      engine.current.set(now.wake, now.at, now.chosen);
    });
    const watch = new ResizeObserver(fit);
    watch.observe(host.current!);
    return () => { gone = true; watch.disconnect(); engine.current?.destroy(); engine.current = null; };
  }, []);
  useEffect(fit, [inset]);
  // Without 3D, the still picture of the watchtower stays, and the strip under it does the work.
  return <div ref={host} aria-hidden data-voyage={missing ? "still" : "live"} className={missing ? "absolute inset-0 bg-[url(/island/threats.webp)] bg-cover bg-center" : "absolute inset-0"} />;
}
