"use client";

import { useEffect, useRef } from "react";
import type { Place, Space } from "@/lib/space";
import type { Inset, Marks } from "@/lib/world";

interface Engine { set: (space: Space, place: Place, marks: Marks) => void; resize: (w: number, h: number, inset: Inset) => void; destroy: () => void }
const NO_MARKS: Marks = {};

/**
 * The picture of the island. Everything in it is also on the page as text and buttons, so it is hidden from screen readers.
 * 3D is loaded only here. Where it is missing or breaks, the flat drawing takes over with the same facts.
 */
export function Island({ space, place, marks = NO_MARKS, inset, go }: { space: Space; place: Place; marks?: Marks; inset: Inset; go: (place: Place) => void }) {
  const host = useRef<HTMLDivElement>(null), engine = useRef<Engine | null>(null), latest = useRef({ space, place, marks, inset, go });
  useEffect(() => {
    latest.current = { space, place, marks, inset, go };
    engine.current?.set(space, place, marks);
  }, [space, place, marks, inset, go]);
  const fit = () => {
    const { width, height } = host.current?.getBoundingClientRect() ?? {};
    if (width && height) engine.current?.resize(width, height, latest.current.inset);
  };
  useEffect(() => {
    let gone = false;
    const start = (next: Engine) => {
      engine.current?.destroy();
      engine.current = next;
      const now = latest.current;
      fit();
      next.set(now.space, now.place, now.marks);
    };
    const leave = (p: Place) => latest.current.go(p);
    const flat = () => import("@/lib/scene").then(({ Scene }) => {
      if (gone) return;
      const canvas = document.createElement("canvas");
      canvas.className = "block h-full w-full touch-none";
      const scene = new Scene(canvas, leave);
      host.current!.append(canvas);
      start({ set: (s, p) => scene.set(s, p), resize: (w, h, i) => scene.resize(w, h, i), destroy: () => { scene.destroy(); canvas.remove(); } });
    });
    void import("@/lib/world").then(({ World, hasWebGL }) => {
      if (gone) return;
      if (!hasWebGL()) return flat();
      try { start(new World(host.current!, leave, () => void flat())); } catch { return flat(); }
    });
    const watch = new ResizeObserver(fit);
    watch.observe(host.current!);
    return () => { gone = true; watch.disconnect(); engine.current?.destroy(); engine.current = null; };
  }, []);
  useEffect(fit, [inset]);
  return <div ref={host} aria-hidden data-island className="absolute inset-0" />;
}
