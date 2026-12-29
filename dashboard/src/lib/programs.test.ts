import { expect, test } from "vitest";
import type { Item } from "./api";
import { fits, runningPrograms } from "./programs";

const item = (key: string, over: Omit<Item, "key">): Item => ({ key, ...over }) as Item;
const browser = "C:\\Program Files\\Browser\\browser.exe";
const lists = {
  processes: [
    item("1", { name: "browser.exe", pid: 10, path: browser, user: "PC\\me", memory_bytes: 100 }),
    item("2", { name: "browser.exe", pid: 11, path: browser.toUpperCase(), user: "PC\\me", memory_bytes: 50 }),
    item("3", { name: "server.exe", pid: 12, path: null, user: null, memory_bytes: null }),
  ],
  connections: [
    item("a", { pid: 10, process: "browser.exe", remote_address: "192.0.2.1", local_port: 5000 }),
    item("b", { pid: 11, process: "browser.exe", remote_address: "192.0.2.1", local_port: 5001 }),
    item("c", { pid: 12, process: "server.exe", remote_address: null, local_port: 8080 }),
    item("d", { pid: 12, process: "gone.exe", remote_address: "192.0.2.9", local_port: 1 }),
    item("e", { pid: null, process: null, remote_address: "192.0.2.8", local_port: 2 }),
  ],
  startup: [item("s", { name: "Browser", command: `"${browser.toLowerCase()}" --hidden`, enabled: true }), item("t", { name: "Old", command: browser, enabled: false })],
  privacy: [
    item("p", { path: browser, resource: "microphone", last_start: "2027-01-01T00:00:00Z" }), item("q", { path: browser, resource: "camera", last_start: null }),
    item("r", { path: null, resource: "location", last_start: "2027-01-01T00:00:00Z" }),
  ],
};

test("one row for each program, with what each list says about it", () => {
  const [first, second, ...rest] = runningPrograms(lists);
  expect(rest).toEqual([]);
  expect(first).toMatchObject({ name: "browser.exe", copies: 2, memory: 150, accounts: ["PC\\me"], addresses: ["192.0.2.1"], ports: [], starts: ["Browser"], uses: ["microphone"] });
  expect(second).toMatchObject({ name: "server.exe", copies: 1, memory: null, addresses: [], ports: [8080], starts: [], uses: [] });
});

test("the filters", () => {
  const rows = runningPrograms(lists);
  const names = (f: Parameters<typeof fits>[1]) => rows.filter((r) => fits(r, f)).map((r) => r.name);
  expect([names("all").length, names("connected"), names("waiting"), names("starts"), names("uses")]).toEqual([2, ["browser.exe"], ["server.exe"], ["browser.exe"], ["browser.exe"]]);
});
