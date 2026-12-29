import { expect, test } from "vitest";
import type { HomeDevice, Item, Traffic } from "./api";
import { bars, homeName, homeOrder, programsOf, total } from "./network";

const traffic: Traffic = {
  since: "2027-01-01T08:20:00Z", measured: true, restarts: 0, unplaced_received: 5, unplaced_sent: 0,
  hours: [{ at: "2027-01-01T09:00:00Z", received: 100, sent: 10 }],
};
const home = (over: Partial<HomeDevice>): HomeDevice => ({
  id: 1, network: "Home", mac: "02:00:00:00:00:01", address: "192.168.1.5", name: null, label: null, router: false,
  made_up: false, state: "known", first_at: "2027-01-01T08:00:00Z", last_at: "2027-01-01T08:00:00Z", ...over,
});

test("an hour without a report stays unknown", () => {
  expect(bars(traffic, "received", Date.parse("2027-01-01T10:30:00Z")).map((b) => b.value)).toEqual([null, 100, null]);
  expect(total(traffic, "received")).toBe(105);
  expect(total(traffic, "sent")).toBe(10);
});

test("a name leads to programs connected to one of its addresses", () => {
  const name: Item = { key: "a.example", name: "a.example", exists: true, addresses: "1.1.1.1, 2.2.2.2" };
  const to = (process: string | null, remote_address: string | null): Item => ({ key: `${process}${remote_address}`, process, remote_address });
  expect(programsOf(name, [to("b.exe", "2.2.2.2"), to("a.exe", "1.1.1.1"), to("a.exe", "2.2.2.2"), to("c.exe", "3.3.3.3"), to(null, "1.1.1.1")])).toEqual(["a.exe", "b.exe"]);
  expect(programsOf({ ...name, addresses: null }, [to("x.exe", null)])).toEqual([]);
});

test("new devices come first and keep the owner's name", () => {
  expect(homeOrder([home({ id: 1 }), home({ id: 2, router: true }), home({ id: 3, state: "new" })]).map((d) => d.id)).toEqual([3, 2, 1]);
  expect(homeName(home({ label: "Mum's phone", name: "android-1" }))).toBe("Mum's phone");
  expect(homeName(home({ router: true, name: "gw" }))).toBe("Your router");
  expect(homeName(home({}))).toBe("Device without a name");
});
