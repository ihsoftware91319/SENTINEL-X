"use client";

import { ChevronLeft, ChevronRight, Pause, Play } from "lucide-react";
import { useEffect } from "react";
import { dateTime } from "@/lib/facts";
import type { Step } from "@/lib/replay";
import { Button, cx } from "./ui";

export interface ReplayState { steps: Step[]; step: number; playing: boolean; known: boolean; set: (next: { step?: number; playing?: boolean } | null) => void }

const TONE: Record<Step["kind"], string> = { seen: "border-warn", link: "border-accent", nearby: "border-edge", decision: "border-ok" };
const PACE = 3_500;

/** Walks through the records of one event. The picture beside it shows each moment. */
export function ReplayView({ title, replay: r }: { title: string; replay: ReplayState }) {
  const { steps, step, playing, set } = r, last = step >= steps.length - 1;
  useEffect(() => {
    if (!playing) return;
    const id = setTimeout(() => set(last ? { playing: false } : { step: step + 1 }), PACE);
    return () => clearTimeout(id);
  }, [playing, step, last, set]);
  return (
    <>
      <p className="text-sm text-accent-bright">Replay, step {step + 1} of {steps.length}</p>
      <h2 tabIndex={-1} className="text-xl leading-snug font-semibold break-words outline-none">{title}</h2>
      <div className="mt-3 flex flex-wrap gap-2">
        <Button className="px-3" aria-label="Previous step" disabled={step === 0} onClick={() => set({ step: step - 1, playing: false })}><ChevronLeft size={16} aria-hidden /></Button>
        <Button className="px-3" aria-label={playing ? "Pause the replay" : "Play the replay"} onClick={() => set(playing ? { playing: false } : { playing: true, step: last ? 0 : step })}>{playing ? <Pause size={16} aria-hidden /> : <Play size={16} aria-hidden />}</Button>
        <Button className="px-3" aria-label="Next step" disabled={last} onClick={() => set({ step: step + 1, playing: false })}><ChevronRight size={16} aria-hidden /></Button>
        <Button kind="primary" onClick={() => set(null)}>End replay</Button>
      </div>
      <ol aria-label="Steps" className="mt-4">
        {steps.map((s, n) => (
          <li key={`${s.at}${s.title}${n}`}>
            <button type="button" aria-current={n === step ? "step" : undefined} onClick={() => set({ step: n, playing: false })}
              className={cx("w-full border-l-2 py-2 pl-3 text-left transition-colors", TONE[s.kind], n === step ? "bg-raised" : "text-soft hover:text-ink", n > step && "opacity-60")}>
              <time dateTime={new Date(s.at).toISOString()} className="block font-mono text-xs text-faint">{dateTime(new Date(s.at).toISOString())}</time>
              <span className="block break-words">{s.title}</span>
              {n === step && s.detail && <span className="mt-1 block text-sm text-soft">{s.detail}</span>}
            </button>
          </li>
        ))}
      </ol>
      <p aria-live="polite" className="sr-only">{steps[step]?.title}</p>
      {!r.known && <p className="mt-3 text-sm text-soft">The connections of this moment were not recorded, so the picture shows none.</p>}
      <p className="mt-3 text-sm text-faint">Only recorded moments are shown. What happened between them is not known.</p>
    </>
  );
}
