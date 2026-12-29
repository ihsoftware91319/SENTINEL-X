import { api } from "./api";

/** The SHA-1 fingerprint of a password. It is made here and only its first 5 characters are sent. */
export async function fingerprint(password: string): Promise<{ sent: string; kept: string }> {
  const bytes = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(password));
  const text = [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  return { sent: text.slice(0, 5), kept: text.slice(5) };
}

/** How often this password appears in known leaks. 0 means it is in none of them. */
export async function timesLeaked(password: string): Promise<number> {
  const { sent, kept } = await fingerprint(password);
  const { found } = await api<{ found: Record<string, number> }>("/leaks/passwords", "POST", { prefix: sent });
  return found[kept] ?? 0;
}
