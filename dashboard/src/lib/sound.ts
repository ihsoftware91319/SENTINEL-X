"use client";

import { useSyncExternalStore } from "react";

/** Two soft notes, made by the browser. Off until the owner turns them on, and only in this browser. */
const KEY = "sentinel-sounds";
const listeners = new Set<() => void>();
const read = () => { try { return localStorage.getItem(KEY) === "on"; } catch { return false; } };
const subscribe = (f: () => void) => { listeners.add(f); return () => { listeners.delete(f); }; };
let context: AudioContext | null = null;

export const useSound = () => useSyncExternalStore(subscribe, read, () => false);

export function chime() {
  if (!read()) return;
  try {
    context ??= new AudioContext();
    // A browser allows sound only after a click or a key on the page. Until then this stays silent.
    void context.resume();
    for (const [n, pitch] of [523.25, 783.99].entries()) {
      const start = context.currentTime + n * 0.22, tone = context.createOscillator(), level = context.createGain();
      tone.frequency.value = pitch;
      level.gain.setValueAtTime(0, start);
      level.gain.linearRampToValueAtTime(0.06, start + 0.04);
      level.gain.exponentialRampToValueAtTime(0.0001, start + 0.9);
      tone.connect(level).connect(context.destination);
      tone.start(start);
      tone.stop(start + 1);
    }
  } catch { /* A browser without sound still shows everything. */ }
}

export function setSound(on: boolean) {
  try { localStorage.setItem(KEY, on ? "on" : "off"); } catch { /* Then it stays off. */ }
  listeners.forEach((f) => f());
  if (on) chime();
}
