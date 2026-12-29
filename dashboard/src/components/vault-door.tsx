"use client";

import type { ReactNode } from "react";
import { cx } from "./ui";

const BOLTS = Array.from({ length: 12 }, (_, i) => i * 30);

/** The door shows one fact, whether the vault is open. The words beside it say the same. */
export function VaultDoor({ open, children }: { open: boolean; children?: ReactNode }) {
  return (
    <div className="vault relative mx-auto aspect-square w-full max-w-[27rem]" data-open={open || undefined}>
      <svg aria-hidden viewBox="0 0 400 400" className="absolute inset-0 size-full">
        <defs>
          <radialGradient id="vault-room"><stop offset="0" stopColor="#ffdda3" /><stop offset="0.5" stopColor="#c9803f" /><stop offset="1" stopColor="#3a2417" /></radialGradient>
          <linearGradient id="vault-frame" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#2c7480" /><stop offset="1" stopColor="#0a3440" /></linearGradient>
        </defs>
        <circle cx="200" cy="200" r="196" fill="url(#vault-frame)" />
        <circle cx="200" cy="200" r="168" fill="#052530" />
        <circle cx="200" cy="200" r="156" fill="url(#vault-room)" className="vault-room" />
      </svg>
      <div inert={!open || undefined} className={cx("absolute inset-[13%] flex flex-col items-center justify-center text-center", !open && "invisible")}>{children}</div>
      <svg aria-hidden viewBox="0 0 400 400" className="vault-leaf pointer-events-none absolute inset-0 size-full">
        <defs>
          <linearGradient id="vault-leaf" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#e9b27c" /><stop offset="0.5" stopColor="#c2744a" /><stop offset="1" stopColor="#7c3d2b" /></linearGradient>
          <linearGradient id="vault-inner" x1="1" y1="1" x2="0" y2="0"><stop offset="0" stopColor="#d99a66" /><stop offset="1" stopColor="#8f4a33" /></linearGradient>
        </defs>
        {BOLTS.map((a) => <g key={a} transform={`rotate(${a} 200 200)`}><rect className="vault-bolt" x="191" y="22" width="18" height="40" rx="6" fill="#ffe9c9" /></g>)}
        <circle cx="200" cy="200" r="156" fill="url(#vault-leaf)" />
        <circle cx="200" cy="200" r="122" fill="url(#vault-inner)" />
        <circle cx="200" cy="200" r="122" fill="none" stroke="#5e2c20" strokeWidth="3" opacity="0.5" />
        {BOLTS.map((a) => <circle key={a} cx="200" cy="61" r="5" fill="#5e2c20" opacity="0.55" transform={`rotate(${a + 15} 200 200)`} />)}
        <g className="vault-wheel">
          {[0, 60, 120].map((a) => <rect key={a} x="193" y="112" width="14" height="176" rx="7" fill="#fff3e2" transform={`rotate(${a} 200 200)`} />)}
          <circle cx="200" cy="200" r="66" fill="none" stroke="#fff3e2" strokeWidth="12" />
          <circle cx="200" cy="200" r="25" fill="#062f3c" stroke="#fff3e2" strokeWidth="8" />
        </g>
      </svg>
    </div>
  );
}
