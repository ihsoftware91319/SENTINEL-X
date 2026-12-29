import { afterEach, expect, test, vi } from "vitest";
import { fingerprint, timesLeaked } from "./leaks";

afterEach(() => vi.unstubAllGlobals());

test("only five characters of the fingerprint leave the browser", async () => {
  expect(await fingerprint("password")).toEqual({ sent: "5BAA6", kept: "1E4C9B93F3F0682250B6CF8331B7EE68FD8" });
  const calls: string[] = [];
  vi.stubGlobal("fetch", async (_: string, init: RequestInit) => {
    calls.push(String(init.body));
    return new Response(JSON.stringify({ found: { "1E4C9B93F3F0682250B6CF8331B7EE68FD8": 12 } }), { status: 200, headers: { "content-type": "application/json" } });
  });
  expect(await timesLeaked("password")).toBe(12);
  expect(await timesLeaked("a password that nobody leaked")).toBe(0);
  expect(calls[0]).toBe('{"prefix":"5BAA6"}');
  expect(calls.join()).not.toContain("password");
});
