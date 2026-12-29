import { expect, test } from "vitest";
import type { DiagnosticCheck } from "./api";
import { hitHref, noticeHref, verdict } from "./overview";

const check = (state: DiagnosticCheck["state"]): DiagnosticCheck => ({ name: "x", state, text: "", advice: "" });

test("every search result leads to the page that holds it", () => {
  expect(hitHref({ kind: "found", id: "4", list: null })).toBe("/m/forensics?entry=event-4");
  expect(hitHref({ kind: "item", id: "a", list: "firewall" })).toBe("/m/firewall");
  expect(hitHref({ kind: "item", id: "a", list: "software" })).toBe("/m/windows");
  expect(hitHref({ kind: "log", id: "9", list: null })).toBe("/audit");
});

test("a finding in the notices leads to its place on the island", () => {
  expect(noticeHref({ kind: "found", device_id: "d", event_id: 3 })).toContain("event=3");
  expect(noticeHref({ kind: "silent", device_id: "d", event_id: null })).toBe("/devices/view?id=d");
  expect(noticeHref({ kind: "arrived", device_id: null, event_id: null })).toBe("/home");
  expect(noticeHref({ kind: "sign_in", device_id: null, event_id: null })).toBe("/audit");
});

test("what was not checked is never called fine", () => {
  expect(verdict([check("ok"), check("ok")])).toEqual({ state: "ok", text: "SENTINEL X itself works." });
  expect(verdict([check("ok"), check("unknown")]).text).toBe("SENTINEL X itself works. 1 thing could not be judged.");
  expect(verdict([check("unknown")]).state).toBe("unknown");
  expect(verdict([check("bad"), check("warn"), check("ok")])).toEqual({ state: "bad", text: "1 thing is broken. 1 thing needs a look." });
  expect(verdict([]).state).toBe("unknown");
});
