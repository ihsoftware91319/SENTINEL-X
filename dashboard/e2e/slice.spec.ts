/**
 * The first vertical slice: real backend process, real database, real agent process on this
 * machine, real browser. Only the threat databases and the AI on the internet, Ollama (backend.py) and a second computer for the firewall screens (windows.py) are stand-ins. Build the dashboard first (npm run build).
 */
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { expect, test, type Page } from "@playwright/test";

const run = promisify(execFile);
const bin = resolve(process.cwd(), "..", ".venv", process.platform === "win32" ? "Scripts" : "bin");
const SHOTS = process.env.SCREENSHOT_DIR;
const PASSWORD = "an end to end password";

let backend: ChildProcess, agent: ChildProcess | undefined, windows: ChildProcess | undefined;
let database: Server;
let dir: string, base: string, token: string;
const agentEnv = () => ({ ...process.env, SENTINEL_AGENT_DIR: join(dir, "agent") });

/** What an authenticator app shows for this setup key, some half minutes from now. */
const codeOf = (key: string, ahead = 0) => {
  const bits = [...key.replace(/\s/g, "")].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const secret = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const time = Buffer.alloc(8);
  time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + ahead));
  const mac = createHmac("sha1", secret).update(time).digest();
  return String((mac.readUInt32BE(mac.at(-1)! & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
};

const freePort = () =>
  new Promise<number>((done) => {
    const s = createServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address() as { port: number };
      s.close(() => done(port));
    });
  });

/** Something real for the rules to find: a port that databases use, open to the network. */
const openDatabasePort = async () => {
  for (const port of [27017, 9200, 6379, 5432]) {
    const server = createServer();
    const ok = await new Promise<boolean>((done) => {
      server.once("error", () => done(false));
      server.listen(port, "0.0.0.0", () => done(true));
    });
    if (ok) return server;
  }
  throw new Error("every database port on this machine is in use");
};

test.beforeAll(async () => {
  database = await openDatabasePort();
  dir = mkdtempSync(join(tmpdir(), "sentinel-e2e-"));
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  backend = spawn(join(bin, "python"), [join(process.cwd(), "e2e", "backend.py"), "serve"], {
    env: { ...process.env, SENTINEL_DATA_DIR: join(dir, "data"), SENTINEL_PORT: String(port), SENTINEL_HEARTBEAT_INTERVAL_SECONDS: "5" },
  });
  token = await new Promise<string>((done, fail) => {
    let out = "";
    const read = (chunk: Buffer) => {
      out += String(chunk);
      const found = /Setup token: (\S+)/.exec(out)?.[1];
      if (found && out.includes("Uvicorn running")) done(found);
    };
    backend.stdout?.on("data", read);
    backend.stderr?.on("data", read);
    backend.on("exit", () => fail(new Error(out)));
  });
});

test.afterAll(() => {
  database?.close();
  agent?.kill();
  windows?.kill();
  backend.kill();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
});

const shot = async (page: Page, name: string) => {
  if (SHOTS) await page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: true });
};

test.setTimeout(900_000);

test("owner sets up, enrolls this machine, watches it, then revokes it", async ({ page }) => {
  const problems: string[] = [];
  page.on("pageerror", (e) => problems.push(e.message));
  page.on("console", (m) => {
    // 401 before sign-in is expected; anything else, CSP violations included, is a defect.
    if (m.type() === "error" && !m.text().includes("401")) problems.push(`${m.text()} ${m.location().url}`);
  });

  await test.step("setup", async () => {
    await page.goto(base);
    await expect(page.getByRole("heading", { name: "Create the owner account" })).toBeVisible();
    await shot(page, "01-setup");
    await page.getByLabel("Setup token").fill(token);
    await page.getByLabel("Username").fill("owner");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await page.getByLabel("Repeat password").fill(PASSWORD);
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.getByText("No devices are enrolled")).toBeVisible();
    await expect(page.getByText("Live", { exact: true })).toBeVisible();
    await shot(page, "02-empty");
  });

  await test.step("enroll with the real agent", async () => {
    await page.getByRole("button", { name: "Enroll a device" }).first().click();
    const command = await page.locator("dialog code").first().innerText();
    await shot(page, "03-enroll");
    await run(join(bin, "sentinel-agent"), [...command.split(" ").slice(1), "--name", "E2E machine"], { env: agentEnv() });
    await expect(page.getByText("E2E machine is enrolled")).toBeVisible();
    await page.getByRole("button", { name: "Done" }).click();
  });

  await test.step("live telemetry arrives without a reload", async () => {
    agent = spawn(join(bin, "sentinel-agent"), ["run"], { env: agentEnv(), stdio: "ignore" });
    await expect(page.getByText("1 of 1 device reporting")).toBeVisible();
    if (process.platform !== "win32") await expect(page.getByText("E2E machine: antivirus and firewall not checked")).toBeVisible();
    await shot(page, "04-overview");
    await page.getByRole("list", { name: "Your devices" }).getByRole("button", { name: /^E2E machine/ }).click();
    await expect(page.getByText("CPU")).toBeVisible({ timeout: 30_000 });
    await page.getByRole("link", { name: "All details of E2E machine" }).click();
    await expect(page.getByRole("heading", { name: "Capabilities" })).toBeVisible();
    await expect(page.getByText(/processes visible/)).toBeVisible();
    await expect(page.getByRole("img", { name: /^CPU, latest reading \d+%/ })).toBeVisible();
    await page.waitForTimeout(12_000);
    await shot(page, "05-device");
    await page.getByRole("button", { name: "Show table" }).first().click();
    await expect(page.getByRole("region", { name: "CPU readings" })).toBeVisible();
  });

  await test.step("processes, connections and changes come from this machine", async () => {
    await page.getByRole("link", { name: "Processes, services, startup and software" }).click();
    await expect(page.getByRole("heading", { name: "Changes on E2E machine" })).toBeVisible();
    await expect(page.getByText("No changes recorded")).toBeVisible();
    await page.getByRole("button", { name: "Processes" }).click();
    const processes = page.getByRole("region", { name: "Processes table" });
    await expect(processes).toBeVisible({ timeout: 30_000 });
    // The agent itself must be in its own list.
    await page.getByLabel("Search processes").fill(`${process.platform === "win32" ? "python" : "sentinel-agent"}`);
    await expect(processes.getByRole("row").nth(1)).toBeVisible();
    await shot(page, "10-processes");
    await page.getByLabel("Search processes").fill("no such process");
    await expect(page.getByText("Nothing matches your search.")).toBeVisible();
    for (const [button, column] of [["Services", "Starts"], ["Startup and tasks", "Location"], ["Software", "Publisher"], ["Sign-ins and accounts", "Method"], ["Defender detections", "Outcome"]] as const) {
      await page.getByRole("button", { name: button }).click();
      // Nobody may have signed in lately, so this list can be empty or need administrator rights.
      if (button === "Sign-ins and accounts" && process.platform === "win32") {
        await expect(page.getByText(/failed sign-ins? in the last 24 hours|run as administrator/).first()).toBeVisible({ timeout: 60_000 });
      } else if (button === "Defender detections" && process.platform === "win32") {
        await expect(page.getByText(/detections? in the last 30 days/).first()).toBeVisible({ timeout: 60_000 });
      } else if (process.platform === "win32") {
        await expect(page.getByRole("columnheader", { name: column })).toBeVisible({ timeout: 60_000 });
        await expect(page.getByRole("row").nth(1)).toBeVisible();
      } else {
        await expect(page.getByText("This list exists only for Windows.")).toBeVisible();
      }
      await shot(page, `11-${button}`);
    }
    await page.goto(`${base}/m/network`);
    await page.getByLabel("Search connections").fill(new URL(base).port);
    await expect(page.getByText("Open to this device only").first()).toBeVisible();
    await shot(page, "12-network");
  });

  await test.step("an open port becomes an event that can be reviewed", async () => {
    await page.goto(`${base}/map`);
    await expect(page.getByRole("link", { name: /security events? to review/ })).toBeVisible({ timeout: 30_000 });
    await shot(page, "13-overview-events");
    await page.getByRole("link", { name: /security events? to review/ }).click();
    const { port } = database.address() as { port: number };
    const row = page.getByRole("listitem").filter({ has: page.getByRole("heading", { name: `Port ${port} is open`, exact: false }) });
    await expect(row).toContainText("Unusual on E2E machine. Real observation.");
    await row.getByText("Evidence", { exact: true }).click();
    await expect(row.getByText(`Listening on 0.0.0.0:${port}`)).toBeVisible();
    if (process.platform !== "win32") await expect(page.getByText(/Not checked, sign-ins and accounts/)).toBeVisible();
    await shot(page, "14-threats");
    await row.getByRole("button", { name: /^This is expected/ }).click();
    await expect(row).toHaveCount(0);
    await page.getByRole("button", { name: "Reviewed" }).click();
    await expect(row).toContainText("Expected.");
    await row.getByRole("button", { name: /^Review again/ }).click();
    await expect(row).toHaveCount(0);
    await page.getByRole("button", { name: "To review" }).click();
    await expect(row).toBeVisible();
  });

  await test.step("an event is followed as an incident, with a note", async () => {
    const { port } = database.address() as { port: number };
    const title = `Port ${port} is open`;
    const event = page.getByRole("listitem").filter({ has: page.getByRole("heading", { name: title, exact: false }) });
    await event.getByRole("button", { name: /^Follow as an incident/ }).click();
    await expect(event).toContainText("Part of an incident");
    // A real Windows machine can have incidents of its own, for example from what Defender found on it.
    const mine = page.getByRole("listitem").filter({ hasText: "You started this incident." });
    await page.getByRole("button", { name: /^Incidents \(\d+\)$/ }).click();
    await expect(mine).toHaveCount(1);
    await mine.getByLabel("Add a note").fill("Opened by the browser test");
    await mine.getByRole("button", { name: "Add", exact: true }).click();
    await expect(mine.getByRole("list", { name: "Timeline" })).toContainText("Note by owner: Opened by the browser test");
    await shot(page, "16-incident");
    await mine.getByRole("button", { name: /^Close as expected/ }).click();
    await expect(mine).toHaveCount(0);
    await page.getByRole("button", { name: "Show closed" }).click();
    await mine.getByRole("button", { name: /^Open again/ }).click();
    await page.getByRole("button", { name: "Show open" }).click();
    await expect(mine).toHaveCount(1);
  });

  await test.step("a threat database is off, refuses a wrong key, and answers with a right one", async () => {
    await expect(page.getByText("Off. Nothing is sent.")).toHaveCount(3);
    await expect(page.getByLabel("Check an address")).toHaveCount(0);
    await page.getByRole("button", { name: "Turn on AbuseIPDB" }).click();
    await page.getByLabel("AbuseIPDB key").fill("wrong-key-0123456789");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText("AbuseIPDB did not accept the key. The key was not saved.")).toBeVisible();
    await page.getByLabel("AbuseIPDB key").fill("right-key-0123456789");
    await shot(page, "17-turn-on");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText(/On for addresses in security events only/)).toBeVisible();
    await page.getByLabel("Check an address").fill("192.168.1.1");
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await expect(page.getByText(/Private ones stay here/)).toBeVisible();
    await page.getByLabel("Check an address").fill("93.184.216.34");
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await expect(page.getByText(/Listed as malicious/)).toBeVisible();
    await expect(page.getByText("(External intelligence)")).toBeVisible();
    await shot(page, "18-databases");
    await page.getByRole("button", { name: "Change AbuseIPDB" }).click();
    await page.getByRole("button", { name: "Turn off and delete the key" }).click();
    await expect(page.getByText("Off. Nothing is sent.")).toHaveCount(3);
  });

  await test.step("a firewall change waits for approval, happens, and is undone", async () => {
    await page.goto(`${base}/manager`);
    await page.getByRole("button", { name: "Enroll a device" }).click();
    const code = /--code (\S+)/.exec(await page.locator("dialog code").first().innerText())![1]!;
    windows = spawn(join(bin, "python"), [join(process.cwd(), "e2e", "windows.py"), base, code, join(dir, "game")], { stdio: ["pipe", "ignore", "inherit"] });
    await expect(page.getByText("Stand-in PC is enrolled")).toBeVisible();
    await page.getByRole("button", { name: "Done" }).click();

    // The policy noticed the firewall that is off. Approving needs the right password.
    await page.goto(base);
    await page.getByRole("link", { name: "1 change waits for your decision" }).click({ timeout: 30_000 });
    await page.getByRole("button", { name: "Review: Turn on the firewall for Public networks" }).click();
    await shot(page, "19-approve");
    await page.getByLabel("Your password").fill("wrong");
    await page.getByRole("button", { name: "Approve" }).click();
    await expect(page.getByText("That password is not correct.")).toBeVisible();
    await page.getByRole("button", { name: "Decline" }).click();
    await expect(page.getByText("Nothing is waiting")).toBeVisible();

    await page.goto(`${base}/m/firewall`);
    await page.getByRole("button", { name: "Stand-in PC" }).click();
    await expect(page.getByText("2 rules, 2 switched on")).toBeVisible();
    await page.getByLabel("Internet address").fill("192.168.1.7");
    await page.getByRole("button", { name: "Review this block" }).click();
    await expect(page.getByText(/Only a single address on the internet can be blocked/)).toBeVisible();
    await page.getByLabel("Internet address").fill("93.184.216.34");
    await page.getByRole("button", { name: "Review this block" }).click();
    await expect(page.getByRole("dialog")).toContainText("What changes on Stand-in PC");
    // Closing without a decision leaves it waiting, and the same button opens it again.
    await page.keyboard.press("Escape");
    await expect(page.getByText("Waiting for your decision.", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Review this block" }).click();
    await page.getByLabel("Your password").fill(PASSWORD);
    await shot(page, "20-block");
    await page.getByRole("button", { name: "Approve" }).click();
    await expect(page.getByText(/In place, seen in Windows' own list/)).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText("4 rules, 4 switched on")).toBeVisible();
    // The form says what is true now, and every column fits without squeezing another.
    await expect(page.getByText("Already blocked by SENTINEL X.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Review this block" })).toBeDisabled();
    await expect(page.getByText(/already under way/)).toHaveCount(0);
    const table = page.getByRole("region", { name: "Firewall rules table" });
    expect(await table.evaluate((e) => e.scrollWidth - e.clientWidth), "the rules scroll sideways").toBeLessThanOrEqual(0);
    const own = table.getByRole("row", { name: /block 93\.184\.216\.34/ });
    await expect(own).toHaveCount(2);
    for (const row of await own.all()) expect((await row.boundingBox())!.height).toBeLessThan(80);
    await table.scrollIntoViewIfNeeded();
    await shot(page, "21-firewall");
    await page.getByRole("button", { name: "Undo: Block 93.184.216.34" }).click();
    await page.getByLabel("Your password").fill(PASSWORD);
    await page.getByRole("button", { name: "Approve" }).click();
    await expect(page.getByText("Nothing is blocked")).toBeVisible({ timeout: 30_000 });
    await expect(page.getByRole("button", { name: "Review this block" })).toBeEnabled();
    await expect(page.getByText("2 rules, 2 switched on")).toBeVisible();

    await page.goto(`${base}/m/automation`);
    await expect(page.getByRole("heading", { name: "Undo: Block 93.184.216.34" })).toBeVisible();
    await shot(page, "22-automation");
    await page.getByRole("link", { name: "Policy Editor", exact: true }).last().click();
    await page.getByRole("button", { name: "Turn off: Suggest turning Windows Firewall back on" }).click();
    await expect(page.getByRole("button", { name: "Turn on: Suggest turning Windows Firewall back on" })).toBeVisible();
  });

  await test.step("the radar draws who each program talks to, and marks the address of an open event", async () => {
    await page.goto(`${base}/m/network`);
    await page.getByRole("button", { name: "Stand-in PC" }).click();
    await expect(page.getByRole("img", { name: "Map of Stand-in PC: 6 programs connected to 24 internet addresses and 3 addresses on the local network" })).toBeVisible({ timeout: 30_000 });
    const programs = page.getByRole("region", { name: "Connected programs" });
    await expect(programs.getByRole("button")).toHaveCount(7);
    await expect(programs.getByRole("button").first()).toContainText("powershell.exe");
    await expect(programs).toContainText("445 TCP");
    await shot(page, "25-radar");
    await programs.getByRole("button", { name: /powershell/ }).click();
    await expect(programs).toContainText("93.184.216.34:443");
    await expect(programs).toContainText("powershell.exe");
    await shot(page, "26-radar-program");
  });

  await test.step("a phone's own findings and checks are shown", async () => {
    await page.goto(`${base}/manager`);
    await page.getByRole("button", { name: "Enroll a device" }).click();
    await expect(page.locator("dialog")).toContainText("bash scripts/start.sh --phone");
    const code = /--code (\S+)/.exec(await page.locator("dialog code").first().innerText())![1]!;
    await run(join(bin, "python"), [join(process.cwd(), "e2e", "phone.py"), base, code]);
    await expect(page.getByText("Stand-in phone is enrolled")).toBeVisible();
    await page.getByRole("button", { name: "Done" }).click();
    await page.goto(`${base}/m/threats`);
    const event = page.getByRole("listitem").filter({ has: page.getByRole("heading", { name: "Torch has no icon but may use sensitive data" }) });
    await expect(event).toContainText("Suspicious on Stand-in phone. Inferred from real data.");
    await expect(page.getByText(/^Checked on the phone: 12 added apps, screen lock\./)).toBeVisible();
    await expect(page.getByText("Not checked, added certificates: Android denied access")).toBeVisible();
    await expect(page.getByText("An app without an icon has sensitive permissions")).toBeVisible();
    await shot(page, "24-phone");
    await page.goto(`${base}/m/presence`);
    await expect(page.getByText("Moved in an unusual way")).toBeVisible();
    await expect(page.getByRole("list", { name: "Signs" }).getByRole("listitem")).toHaveCount(4);
    await shot(page, "29-presence");
    await page.goto(`${base}/m/antitheft`);
    await expect(page.getByText("Ready, not guarding")).toBeVisible();
    await expect(page.getByText("4% in 2 h 30 min")).toBeVisible();
    await expect(page.getByText("The guarded phone was moved")).toBeVisible();
    await shot(page, "30-antitheft");
    await page.goto(`${base}/map`);
    await expect(page.getByText("Needs action")).toBeVisible();
    await expect(page.getByText("Screen lock", { exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Latest security events" })).toBeVisible();
    await expect(page.getByRole("img", { name: /^Traffic on E2E machine, latest reading/ })).toBeVisible();
    const map = page.getByRole("region", { name: "Live map" });
    await map.getByRole("button", { name: "Stand-in PC" }).click();
    await expect(map.getByRole("img", { name: /^Map of Stand-in PC: 6 programs connected to 24 internet addresses/ })).toBeVisible();
    await expect(page.getByRole("list", { name: "Devices" }).getByRole("link")).toHaveCount(3);
    await expect(page.getByRole("region", { name: "AI recommendations" })).toContainText("Ollama is not running on this computer. Everything else works without it.");
    await shot(page, "27-command-center");
  });

  await test.step("posture, capabilities, programs, sensors and biometrics put the reports together", async () => {
    await page.goto(`${base}/posture`);
    await expect(page.getByRole("region", { name: "In one sentence" })).toContainText(/protections? (is|are) off that should be on/);
    const phone = page.getByRole("region", { name: "Stand-in phone" });
    await expect(phone.getByText("Screen lock", { exact: true })).toBeVisible();
    await expect(page.getByText("With it, a stolen password is not enough to get in.")).toBeVisible();
    await shot(page, "78-posture");
    await page.goto(`${base}/devices`);
    await page.getByRole("button", { name: "Available", exact: true }).click();
    await expect(page.getByRole("region", { name: "Capability matrix" }).last().getByRole("rowheader").first()).toBeVisible();
    await shot(page, "79-capabilities");
    await page.goto(`${base}/m/apps`);
    const pc = page.getByRole("region", { name: "Stand-in PC", exact: true });
    await pc.getByRole("button", { name: /^Connected \(/ }).click();
    await expect(pc.getByRole("list", { name: "Running programs" }).getByText(/^Connected to /).first()).toBeVisible();
    await expect(page.getByText("The list of apps stays on the phone")).toBeVisible();
    await shot(page, "80-programs");
    await page.goto(`${base}/m/sensors`);
    await expect(page.getByRole("list", { name: "Weight of each sign" }).getByRole("listitem")).toHaveCount(4);
    await shot(page, "81-signals");
    await page.goto(`${base}/m/biometric`);
    await expect(page.getByText("No fingerprint, face or voice is ever read, stored or sent.")).toBeVisible();
    await shot(page, "82-biometrics");
  });

  await test.step("flying in, asking, and flying out again", async () => {
    await page.goto(base);
    const panel = page.getByRole("complementary", { name: "Details" }), trail = page.getByRole("navigation", { name: "Where you are" });
    await expect(panel).toContainText("3 of 3 devices reporting");
    await panel.getByRole("list", { name: "Your devices" }).getByRole("button", { name: /^Stand-in PC/ }).click();
    await expect(panel.getByRole("list", { name: "Walls" }).getByRole("button")).toHaveCount(3);
    await expect(panel.getByRole("list", { name: "Connected programs" }).getByRole("button")).toHaveCount(7);
    // The words are part of the picture, so the click goes through them to the canvas. A slow computer is still flying after
    // a second, so wait until the word stays where it is.
    const place = async () => (await page.locator('[data-pin="w:Firewall"]').boundingBox())!;
    let word = await place();
    await expect(async () => {
      const before = word;
      await page.waitForTimeout(700);
      word = await place();
      expect(Math.hypot(word.x - before.x, word.y - before.y)).toBeLessThan(3);
    }).toPass({ timeout: 30_000 });
    await shot(page, "30-fly-device");
    // Drawing in software can pause in the middle of the flight, which looks like standing still. Then the first click misses.
    await expect(async () => {
      word = await place();
      await page.mouse.click(word.x + word.width / 2, word.y + word.height / 2);
      await expect(panel.getByRole("heading", { name: "Firewall" })).toBeVisible({ timeout: 2_000 });
    }).toPass({ timeout: 30_000 });
    await page.keyboard.press("Escape");
    await panel.getByRole("button", { name: /^browser\.exe/ }).click();
    await expect(panel.getByRole("list", { name: "Connected to" }).getByRole("listitem")).toHaveCount(16);
    await page.waitForTimeout(1500);
    await shot(page, "31-fly-program");
    await page.goBack();
    await expect(trail.getByText("Stand-in PC")).toHaveAttribute("aria-current", "location");
    await page.keyboard.press("Escape");
    await expect(panel).toContainText("3 of 3 devices reporting");

    // The first full minute after the stand-in sent its connections: the same picture, from the stored history.
    const history = await page.evaluate(async () => {
      const get = async (path: string) => (await fetch(`/api/v1${path}`, { headers: { "X-Sentinel-Request": "1" } })).json();
      const devices = (await get("/devices")) as { id: string; name: string }[];
      return get(`/devices/${devices.find((d) => d.name === "Stand-in PC")!.id}/connection-history`);
    }) as { read: [string, string][] };
    const minute = String(Math.ceil(Date.parse(history.read[0]![0]) / 60_000) * 60_000);
    // That minute can be chosen once the next one has begun, which is up to two minutes after the first report.
    await page.getByRole("button", { name: "Rewind", exact: true }).click();
    await expect(async () => {
      await page.getByRole("slider", { name: "Moment" }).fill(minute);
      await expect(page.getByRole("button", { name: "Back to now" })).toBeVisible({ timeout: 1_000 });
    }).toPass({ timeout: 125_000 });
    await expect(panel.getByRole("heading", { name: "Your devices back then" })).toBeVisible();
    await panel.getByRole("button", { name: /^Stand-in PC/ }).click();
    await expect(panel).toContainText("The state of the walls is not");
    await expect(panel.getByRole("list", { name: "Connected programs" }).getByRole("button")).not.toHaveCount(0);
    await shot(page, "35-rewind");
    await page.getByRole("button", { name: "Back to now" }).click();
    await expect(panel.getByRole("list", { name: "Walls" })).toBeVisible();

    // From another page the bar leads back to the picture, at the right place.
    await page.goto(`${base}/settings`);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await page.keyboard.press("Control+k");
    const bar = page.getByRole("dialog", { name: "Ask or find anything" });
    await expect(page.getByText(/^On\. \d+ connections? stored/)).toBeVisible();
    await bar.getByLabel("Your question").fill("What is browser doing?");
    await expect(bar.getByRole("region", { name: "Answer" })).toContainText("browser.exe on Stand-in PC is connected to 16 internet addresses.");
    await expect(bar).toContainText("Open questions need the AI analyst, which is not set up.");
    await shot(page, "32-ask");
    await page.keyboard.press("Enter");
    await expect(panel.getByRole("heading", { name: "browser.exe" })).toBeVisible();
    await page.getByRole("button", { name: /^Ask/ }).click();
    await bar.getByLabel("Your question").fill("torch");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    await expect(panel.getByRole("heading", { name: "Torch has no icon but may use sensitive data" })).toBeVisible();
    await expect(panel.getByRole("button", { name: /^This is expected/ })).toBeVisible();
    await page.mouse.move(0, 0);
    await page.waitForTimeout(1500);
    await shot(page, "33-fly-event");
  });

  await test.step("an event is replayed from its records", async () => {
    const panel = page.getByRole("complementary", { name: "Details" });
    await page.goto(base);
    await panel.getByRole("list", { name: "Needs you" }).getByRole("button", { name: /^powershell\.exe is connected/ }).click();
    await panel.getByRole("button", { name: "Replay it step by step" }).click();
    const steps = panel.getByRole("list", { name: "Steps" });
    await expect(steps.getByRole("button").first()).toContainText("powershell.exe was connected to 93.184.216.34");
    // It plays by itself. Choosing a step stops it, however far it has come.
    await steps.getByRole("button").first().click();
    await panel.getByRole("button", { name: "Next step" }).click();
    await expect(steps.locator("[aria-current=step]")).toContainText("powershell.exe is connected to the internet");
    await shot(page, "37-replay");
    await panel.getByRole("button", { name: "End replay" }).click();
    await expect(panel.getByRole("button", { name: /^Block 93\.184\.216\.34/ })).toBeVisible();
  });

  await test.step("calm mode ends by a key, and by something new", async () => {
    const event = await page.evaluate(async () => {
      const page = await (await fetch("/api/v1/events?limit=200", { headers: { "X-Sentinel-Request": "1" } })).json() as { items: { id: number; title: string }[] };
      return page.items.find((e) => e.title.startsWith("Torch"))!.id;
    });
    const review = (state: string) => page.evaluate(([id, to]) => fetch(`/api/v1/events/${id}/review`, {
      method: "POST", headers: { "X-Sentinel-Request": "1", "Content-Type": "application/json" }, body: JSON.stringify({ state: to }),
    }).then((r) => r.status), [event, state] as const);
    // A real full screen would keep the later steps from changing the size of the window.
    await page.addInitScript(() => { Reflect.deleteProperty(Element.prototype, "requestFullscreen"); });
    await page.goto(base);
    const calm = page.getByRole("button", { name: "Leave calm mode" }), panel = page.getByRole("complementary", { name: "Details" });
    await expect(page.getByRole("button", { name: "Sounds" })).toHaveAttribute("aria-pressed", "false");
    await page.getByRole("button", { name: "Calm mode", exact: true }).click();
    await expect(calm).toContainText(/Nothing new\. \d+ things were already waiting/);
    await expect(panel).toHaveCount(0);
    await shot(page, "38-calm");
    await page.keyboard.press("a");
    await expect(calm).toHaveCount(0);

    expect(await review("expected")).toBe(200);
    await expect(panel.getByRole("list", { name: "Needs you" })).not.toContainText("Torch");
    await page.getByRole("button", { name: "Calm mode", exact: true }).click();
    await expect(calm).toBeVisible();
    expect(await review("open")).toBe(200);
    await expect(calm).toHaveCount(0);
    await expect(panel.getByRole("heading", { name: "Torch has no icon but may use sensitive data" })).toBeVisible();
  });

  await test.step("the timeline shows what happened, and its evidence can be saved and checked", async () => {
    await page.goto(`${base}/m/threats`);
    await page.getByRole("listitem").filter({ has: page.getByRole("heading", { name: "Torch has no icon but may use sensitive data" }) }).getByRole("link", { name: "What else happened around then" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Digital Forensics" })).toBeVisible();
    const list = page.getByRole("list", { name: "Timeline" }), entry = (name: RegExp) => list.getByRole("button", { name });
    await expect(entry(/^Torch has no icon/)).toHaveAttribute("aria-expanded", "true");
    await expect(list).toContainText("Suspicious. To review.");
    await expect(entry(/^Changed the firewall: Block 93\.184\.216\.34/)).toHaveCount(1);
    await expect(entry(/^A device was enrolled: Stand-in phone/)).toHaveCount(1);
    await page.waitForTimeout(1500);
    await shot(page, "45-timeline");
    await page.getByRole("button", { name: /^Found \d+/ }).click();
    await expect(entry(/^Torch has no icon/)).toHaveCount(0);
    await page.getByRole("button", { name: /^Found \d+/ }).click();
    await page.getByLabel("Search the records").fill("torch");
    await expect(list.getByRole("button")).toHaveCount(await entry(/Torch/).count());
    await page.getByLabel("Search the records").fill("");
    // The slider and the picture move together. Everything here happened just now, so the start of the period is empty.
    await page.getByRole("slider", { name: "Moment" }).press("Home");
    await expect(page.getByRole("button", { name: "Back to now" })).toBeVisible();
    // Following an entry moves the list only, never the page under it.
    expect((await page.getByRole("complementary", { name: "Records" }).boundingBox())!.y).toBe(0);
    await page.getByRole("button", { name: "Back to now" }).click();
    await expect(page.getByRole("slider", { name: "Moment" })).toHaveAttribute("aria-valuetext", "Now");
    await page.getByRole("button", { name: "24 hours" }).click();
    await expect(page.getByRole("button", { name: "24 hours" })).toHaveAttribute("aria-pressed", "true");

    const saved = page.waitForEvent("download");
    await page.getByRole("button", { name: "Save an evidence file" }).click();
    const file = join(dir, "evidence.json");
    await (await saved).saveAs(file);
    const evidence = JSON.parse(readFileSync(file, "utf8")) as { format: string; devices: { name: string }[]; events: unknown[] };
    expect(evidence.format).toBe("sentinel-x-evidence");
    expect(evidence.devices.map((d) => d.name).sort()).toEqual(["E2E machine", "Stand-in PC", "Stand-in phone"]);
    expect(evidence.events.length).toBeGreaterThan(1);
    await page.getByLabel("Saved file").setInputFiles(file);
    await expect(page.getByText(/Unchanged\. This evidence file was saved here/)).toBeVisible();
    writeFileSync(file, readFileSync(file, "utf8").replace("Torch", "Porch"));
    await page.getByLabel("Saved file").setInputFiles(file);
    await expect(page.getByText(/Not known\. This file was changed/)).toBeVisible();
  });

  await test.step("the report on the screen is the file that is saved, and the computer writes its own", async () => {
    await page.goto(`${base}/m/reports`);
    const paper = page.frameLocator("iframe[title='Security report']");
    await expect(paper.getByRole("heading", { level: 1 })).toContainText(/serious things? needs? you/);
    await expect(paper.getByText("Torch has no icon but may use sensitive data").first()).toBeVisible();
    // The whole page is shown, without a second scroll bar, in its own type.
    await expect.poll(() => page.locator("iframe").evaluate((f: HTMLIFrameElement) => f.contentDocument!.documentElement.scrollHeight - f.clientHeight)).toBeLessThanOrEqual(1);
    expect(await page.locator("iframe").evaluate((f: HTMLIFrameElement) => f.contentDocument!.fonts.check("20px Unbounded"))).toBe(true);
    await shot(page, "46-report");
    await page.getByRole("button", { name: "Stand-in phone" }).click();
    await expect(paper.getByText("93.184.216.34")).toHaveCount(0);
    await page.getByRole("button", { name: "30 days" }).click();
    const saved = page.waitForEvent("download");
    await page.getByRole("button", { name: "Save the report" }).click();
    const file = join(dir, "report.html");
    await (await saved).saveAs(file);
    await page.getByLabel("Saved file").setInputFiles(file);
    await expect(page.getByText(/Unchanged\. This report was saved here/)).toBeVisible();

    const own = join(dir, "own.html");
    await run(join(bin, "sentinel-agent"), ["report", "--no-open", "--out", own], { env: agentEnv() });
    const alone = await page.context().newPage();
    alone.on("console", (m) => { if (m.type() === "error") problems.push(m.text()); });
    for (const path of [file, own]) {
      await alone.goto(pathToFileURL(path).href);
      await expect(alone.getByRole("heading", { level: 1 })).toBeVisible();
      expect(await alone.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    }
    await shot(alone, "47-own-report");
    await alone.close();
  });

  await test.step("the AI analyst explains an event, and what it made up is left out", async () => {
    await page.goto(`${base}/m/threats`);
    const explain = page.getByRole("button", { name: /^Explain with AI: Port \d+ is open/ }).first();
    await explain.click();
    await expect(page.getByText("Ollama is not running on this computer.")).toBeVisible();
    await page.getByRole("link", { name: "Open the AI Analyst" }).click();
    await expect(page.getByRole("heading", { name: "Set up the private AI on this computer" })).toBeVisible();
    await expect(page.getByText("ollama pull qwen3.5:4b")).toBeVisible();
    await shot(page, "25-analyst-setup");

    // Online: off, refuses a wrong key, and sends only what was shown and agreed to.
    await expect(page.getByText("Off. Nothing is sent.")).toBeVisible();
    await page.getByRole("button", { name: "Turn on online AI" }).click();
    await page.getByLabel("Groq key").fill("wrong-key-0123456789");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText("Groq did not accept the key. The key was not saved.")).toBeVisible();
    await page.getByLabel("Groq key").fill("right-key-0123456789");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText(/^On\. You see what will be sent/)).toBeVisible();
    await shot(page, "39-online-on");
    await page.getByRole("button", { name: "What needs my attention?" }).click();
    const preview = page.getByRole("dialog", { name: "Send this to Groq?" });
    await expect(preview.getByRole("region", { name: "Records to send" })).toContainText("Device computer-A");
    await expect(preview).not.toContainText("E2E machine");
    await shot(page, "40-online-preview");
    await preview.getByRole("button", { name: "Cancel" }).click();
    await expect(preview).toHaveCount(0);
    await expect(page.getByText("No answers yet")).toBeVisible();
    await page.goto(`${base}/m/threats`);
    await explain.click();
    await preview.getByRole("button", { name: "Send to Groq" }).click();
    await expect(page.getByText(/^On E2E machine a program accepts connections\./)).toBeVisible();
    await expect(page.getByText(/openai\/gpt-oss-120b at Groq, took \d+ s/)).toBeVisible();
    await shot(page, "41-online-answer");
    await page.keyboard.press("Control+k");
    const ask = page.getByRole("dialog", { name: "Ask or find anything" });
    await ask.getByLabel("Your question").fill("Why would a port be open?");
    await ask.getByRole("button", { name: /^Ask the AI/ }).click();
    await preview.getByText("The complete text that is sent").click();
    await expect(preview).toContainText("max_completion_tokens");
    await page.keyboard.press("Escape");
    await expect(preview).toHaveCount(0);
    await expect(ask).toBeVisible();
    await ask.getByRole("button", { name: "Close" }).click();
    await page.getByRole("button", { name: "Turn off and delete the key" }).click();
    await expect(page.getByText("Off. Nothing is sent.")).toBeVisible();
    await page.getByRole("button", { name: /^Delete the answer/ }).click();
    await expect(page.getByText("No answers yet")).toBeVisible();

    writeFileSync(join(dir, "data", "ollama"), "");
    await expect(page.getByLabel("Your question")).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText(/One model in Ollama is not used/)).toBeVisible();
    await expect(page.getByLabel("Model")).toHaveValue("qwen3.5:4b");
    await page.getByLabel("Model").selectOption("llama3:latest");
    await expect(page.getByText(/llama3:latest was not tested with SENTINEL X/)).toBeVisible();
    await page.getByLabel("Model").selectOption("qwen3.5:4b");
    await expect(page.getByText(/was not tested with SENTINEL X/)).toHaveCount(0);
    await page.goto(`${base}/m/threats`);
    await explain.click();
    await expect(page.getByRole("heading", { name: "Answers" })).toBeVisible();
    await expect(page.getByText(/Reading \d+ records/)).toBeVisible();
    await expect(page.getByText("It stops by itself after 15 minutes.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Stop", exact: true })).toBeVisible();
    await expect(page.getByText("A program on this computer accepts connections from other devices.")).toBeVisible();
    await expect(page.getByText("2 statements of the AI were left out")).toBeVisible();
    await expect(page.getByText(/invented\.exe|Turn off the firewall/)).toHaveCount(0);
    await page.getByRole("button", { name: "Show record E1" }).first().click();
    // Record 1 is the event that was asked about. Related events of the machine can follow it.
    await expect(page.getByText(/^Security event on E2E machine/).first()).toHaveText(/^Security event on E2E machine: Port \d+ is open/);
    await shot(page, "26-analyst");
    await page.getByRole("button", { name: "What needs my attention?" }).click();
    await expect(page.getByRole("button", { name: /^Delete the answer/ })).toHaveCount(2);
    await page.getByRole("button", { name: "Delete the answer: What needs my attention?" }).click();
    await expect(page.getByRole("button", { name: /^Delete the answer/ })).toHaveCount(1);
    await page.goto(`${base}/map`);
    const ai = page.getByRole("region", { name: "AI recommendations" });
    await expect(ai).toContainText("A program on this computer accepts connections from other devices.");
    await expect(ai.getByRole("list", { name: "What you can do" }).getByRole("listitem")).not.toHaveCount(0);
    await ai.getByRole("button", { name: "What needs my attention?" }).click();
    await expect(ai.getByRole("status")).toContainText(/Reading \d+ records|Writing the answer/);
    await expect(ai.getByRole("heading", { name: "What needs my attention?" })).toBeVisible();
    await expect(ai.getByRole("link", { name: "See the records behind it" })).toBeVisible({ timeout: 30_000 });
    await shot(page, "29-command-center-ai");

    await page.keyboard.press("/");
    const bar = page.getByRole("dialog", { name: "Ask or find anything" });
    await bar.getByLabel("Your question").fill("Why would a port be open?");
    await bar.getByRole("button", { name: /^Ask the AI/ }).click();
    await expect(bar).toContainText("Written by AI. It can be wrong.", { timeout: 30_000 });
    await expect(bar).toContainText("A program on this computer accepts connections from other devices.");
    await shot(page, "34-ask-ai");
    await bar.getByRole("button", { name: "Close" }).click();
  });

  await test.step("an incident has a workspace, and the AI writes a report that can be saved", async () => {
    await page.goto(`${base}/m/threats`);
    await page.getByRole("button", { name: /^Incidents \(\d+\)$/ }).click();
    await page.getByRole("listitem").filter({ hasText: "You started this incident." }).getByRole("link", { name: /^Open the workspace/ }).click();
    await expect(page.getByRole("heading", { level: 1, name: /^Port \d+ is open/ })).toBeVisible();
    const notes = page.getByRole("list", { name: "Notes" }), near = page.getByRole("region", { name: "Around the incident" });
    await expect(notes).toContainText("Opened by the browser test");
    await near.getByRole("button", { name: /^A device was enrolled: E2E machine/ }).click();
    await near.getByRole("button", { name: "Keep it in this incident" }).click();
    await expect(notes).toContainText(/Kept from .*: A device was enrolled: E2E machine/);
    await expect(near.getByText("Kept in your notes.")).toBeVisible();
    await page.getByRole("button", { name: "Explain this incident" }).click();
    await expect(page.getByText("A program on this computer accepts connections from other devices.").first()).toBeVisible({ timeout: 30_000 });
    await expect(page.getByRole("button", { name: "Explain this incident" })).toBeEnabled({ timeout: 30_000 });
    await shot(page, "68-workspace");
    const evidence = page.waitForEvent("download");
    await page.getByRole("button", { name: "Save the evidence as a file" }).click();
    expect((await evidence).suggestedFilename()).toMatch(/evidence.*\.json$/);

    await page.goto(`${base}/m/reports`);
    await page.getByRole("button", { name: "Write about the last 7 days" }).click();
    const file = page.waitForEvent("download");
    await page.getByRole("button", { name: "Save as a file: Report on the last 7 days" }).click({ timeout: 30_000 });
    await shot(page, "69-ai-report");
    const written = join(dir, "ai-report.html");
    await (await file).saveAs(written);
    const alone = await page.context().newPage();
    alone.on("console", (m) => { if (m.type() === "error") problems.push(m.text()); });
    await alone.goto(pathToFileURL(written).href);
    await expect(alone.getByRole("heading", { name: "The records behind it" })).toBeVisible();
    await expect(alone.getByText(/An AI can be wrong/)).toBeVisible();
    await shot(alone, "70-ai-report-file");
    await alone.close();
  });

  await test.step("an emergency cuts a computer off, and a leaked password is found", async () => {
    await page.goto(`${base}/emergency`);
    await expect(page.getByText("No computer is cut off")).toBeVisible();
    await page.getByRole("button", { name: "Cut off Stand-in PC" }).click();
    await expect(page.getByRole("dialog")).toContainText("Your home network keeps working");
    await page.getByLabel("Your password").fill(PASSWORD);
    await shot(page, "71-emergency");
    await page.getByRole("button", { name: "Approve" }).click();
    await expect(page.getByRole("heading", { name: "Cut off right now" })).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText(/In place, seen in Windows' own list/)).toBeVisible({ timeout: 30_000 });
    await shot(page, "72-cut-off");
    await page.getByRole("button", { name: "Undo: Cut this computer off the internet" }).click();
    await page.getByLabel("Your password").fill(PASSWORD);
    await page.getByRole("button", { name: "Approve" }).click();
    await expect(page.getByText("No computer is cut off")).toBeVisible({ timeout: 30_000 });

    await page.goto(`${base}/leaks`);
    const candidate = page.getByLabel("Password to check"), asked: string[] = [];
    page.on("request", (r) => { if (r.url().endsWith("/leaks/passwords")) asked.push(r.postData() ?? ""); });
    await candidate.fill("password");
    await page.getByRole("button", { name: "Check this password" }).click();
    await expect(page.getByText("This password has leaked, 12 times.")).toBeVisible();
    await expect(candidate).toHaveValue("");
    expect(asked).toEqual(['{"prefix":"5BAA6"}']);
    await shot(page, "73-leaks");
    await candidate.fill("nobody leaked this one");
    await page.getByRole("button", { name: "Check this password" }).click();
    await expect(page.getByText("This password is in no leak that Pwned Passwords knows.")).toBeVisible();

    await page.goto(`${base}/policies`);
    await page.getByRole("button", { name: "Turn on: Block known malicious addresses without asking" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByRole("dialog"), "it takes the password").toBeVisible();
    await page.getByLabel("Your password").fill(PASSWORD);
    await page.getByRole("dialog").getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByRole("button", { name: "Turn off: Block known malicious addresses without asking" })).toBeVisible();
    await shot(page, "74-policies");
    await page.getByRole("button", { name: "Turn off: Block known malicious addresses without asking" }).click();
    await expect(page.getByRole("button", { name: "Turn on: Block known malicious addresses without asking" })).toBeVisible();

    await page.goto(`${base}/integrations`);
    await expect(page.getByRole("heading", { name: "Pwned Passwords" })).toBeVisible();
    await shot(page, "75-integrations");
  });

  await test.step("every navigation entry opens a page", async () => {
    const links = page.getByRole("navigation", { name: "Main" }).getByRole("link"), menu = page.getByRole("button", { name: "All rooms" });
    await menu.click();
    expect(await links.count()).toBe(38);
    await shot(page, "07-rooms");
    await page.getByRole("button", { name: "Close" }).click();
    for (let n = 0; n < 38; n++) {
      await menu.click();
      const link = links.nth(n), name = (await link.innerText()).split("\n")[0]!;
      await link.click();
      await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
      if (["Smartwatch Integration", "Settings"].includes(name)) await shot(page, `06-${name}`);
    }
  });

  await test.step("notices, live activity, search and diagnostics show what was recorded", async () => {
    await page.goto(base);
    await page.getByRole("button", { name: /^Notices/ }).click();
    const notices = page.getByRole("dialog", { name: "Notices" });
    await expect(notices.getByRole("link").first()).toBeVisible();
    await shot(page, "60-notices");
    await notices.getByRole("button", { name: "Close" }).click();
    // Looking takes the count away. What arrives a moment later, such as a device that fell silent, is new again.
    await expect(async () => {
      const bell = page.getByRole("button", { name: /^Notices/ });
      if ((await bell.getAttribute("aria-label")) !== "Notices") {
        await bell.click();
        await notices.getByRole("button", { name: "Close" }).click();
      }
      await expect(page.getByRole("button", { name: "Notices", exact: true })).toBeVisible({ timeout: 5_000 });
    }).toPass({ timeout: 40_000 });

    await page.goto(`${base}/activity`);
    await expect(page.getByRole("list", { name: "Earlier" }).getByRole("button").first()).toBeVisible();
    await shot(page, "61-activity");

    await page.keyboard.press("/");
    const bar = page.getByRole("dialog", { name: "Ask or find anything" });
    await bar.getByLabel("Your question").fill("enroll");
    await bar.getByRole("button", { name: /in everything that was recorded/ }).click();
    await expect(page.getByLabel("Words to look for")).toHaveValue("enroll");
    await expect(page.getByRole("list", { name: "Audit log" }).getByText("Device enroll").first()).toBeVisible();
    await shot(page, "62-search");
    await page.getByLabel("Words to look for").fill("no such thing anywhere");
    await expect(page.getByText("Nothing recorded holds “no such thing anywhere”")).toBeVisible();

    await page.goto(`${base}/diagnostics`);
    const own = page.getByRole("list", { name: "This computer" });
    await expect(own.getByText("It can be read completely and is not damaged.")).toBeVisible();
    await expect(own.getByText(/entries are there and unchanged/)).toBeVisible();
    await expect(page.getByRole("list", { name: "E2E machine" }).getByText("Reports", { exact: true })).toBeVisible();
    await shot(page, "63-diagnostics");
  });

  await test.step("every landmark leads to its rooms", async () => {
    await page.goto(base);
    const line = page.getByRole("navigation", { name: "Island" }), panel = page.getByRole("complementary", { name: "Details" });
    for (const name of ["Network", "Firewall", "Files", "You", "Programs", "Threats", "Analyst", "Devices"]) {
      await line.getByRole("link", { name, exact: true }).click();
      await expect(panel.getByRole("heading", { name, exact: true })).toBeVisible();
      await expect(line.getByRole("link", { name, exact: true })).toHaveAttribute("aria-current", "location");
    }
    await panel.getByRole("list", { name: "Rooms" }).getByRole("link", { name: /^Device Manager/ }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Device Manager" })).toBeVisible();
  });

  await test.step("the connection history can be stopped and deleted", async () => {
    await page.goto(`${base}/settings`);
    await page.getByRole("button", { name: "Stop keeping it" }).click();
    await expect(page.getByText(/^Off\. \d+ connections? stored/)).toBeVisible();
    await shot(page, "36-history");
    await page.getByRole("button", { name: "Delete the history" }).click();
    await page.getByRole("button", { name: "Delete it" }).click();
    await expect(page.getByText("Off. Nothing is stored.")).toBeVisible();
    await page.goto(base);
    await page.getByRole("button", { name: "Rewind", exact: true }).click();
    await expect(page.getByText("The history is off. You can turn it on in Settings.")).toBeVisible();
  });

  await test.step("files made unreadable on the computer raise a warning without their names", async () => {
    const folder = join(dir, "Private folder");
    mkdirSync(folder);
    const files = Array.from({ length: 24 }, (_, n) => join(folder, `Salary ${n}.pdf`));
    for (const f of files) writeFileSync(f, Buffer.concat([Buffer.from("%PDF-1.7"), randomBytes(5000)]));
    await page.goto(`${base}/m/files`);
    await expect(page.getByText("No folder is watched for ransomware")).toBeVisible();
    await shot(page, "40-files-off");
    const local = async (...args: string[]) => (await run(join(bin, "sentinel-agent"), args, { env: agentEnv() })).stdout;
    expect(await local("watch", "add", folder)).toContain("1. Folder 1: ");
    const row = page.getByRole("list", { name: "Files on E2E machine" });
    await expect(row).toContainText("24 files", { timeout: 60_000 });
    await expect(page.getByText("Watching", { exact: true })).toBeVisible();
    for (const f of files.slice(0, 14)) writeFileSync(f, randomBytes(5000));
    await expect(page.getByText("Files are being made unreadable in: Folder 1")).toBeVisible({ timeout: 60_000 });
    await expect(page.getByText(/Salary|Private folder/)).toHaveCount(0);
    await shot(page, "41-files-warning");
    expect(await local("watch", "report")).toContain("Salary 3.pdf");
  });

  await test.step("an attack drill shows what was noticed and what was missed", async () => {
    await page.goto(`${base}/m/drill`);
    await expect(page.getByText("No drill has run on E2E machine yet")).toBeVisible();
    await expect(page.getByRole("list", { name: "Missed on Stand-in phone" })).toContainText("Bluetooth is off, so tags cannot be heard.");
    const local = await run(join(bin, "sentinel-agent"), ["drill"], { env: agentEnv() });
    expect(local.stdout).toContain("Everything the drill made is removed again.");
    const missed = page.getByRole("list", { name: "Missed on E2E machine" });
    await expect(missed).toContainText("Ransomware that has reached only 5 files so far", { timeout: 60_000 });
    await expect(page.getByRole("list", { name: "Noticed on E2E machine" })).toContainText("A program disguised as a PDF");
    await expect(page.getByRole("list", { name: "Not tried on E2E machine" })).toContainText("Somebody guesses your password");
    await expect(page.getByText(/SENTINEL X was not running/)).toHaveCount(0);
    await shot(page, "50-drill");
  });

  await test.step("who used the camera and microphone, and an odd program that did", async () => {
    await page.goto(`${base}/m/privacy`);
    // On Windows this machine is a Windows computer too, and shown first.
    await page.getByRole("button", { name: "Stand-in PC" }).click();
    await expect(page.getByText("In use now").first()).toBeVisible();
    const mic = page.getByRole("list", { name: "Microphone use on Stand-in PC" });
    await expect(mic.getByRole("listitem").first()).toContainText("calls.exe");
    await expect(mic).not.toContainText("free-game.exe");
    writeFileSync(join(dir, "game"), "");
    await expect(mic).toContainText("free-game.exe", { timeout: 30_000 });
    await expect(page.getByText("An unusual program used your microphone: free-game.exe")).toBeVisible();
    await expect(page.locator("dl", { hasText: "Desktop programs" })).toHaveCount(3);
    await shot(page, "43-privacy");
    await page.getByRole("button", { name: "E2E machine" }).click();
    await expect(process.platform === "win32" ? page.getByRole("heading", { name: "Microphone" }) : page.getByText("This list exists only for Windows.")).toBeVisible();
  });

  await test.step("a file goes into the vault, is encrypted there, and comes back", async () => {
    const secret = "a password only for the vault", original = Buffer.concat([Buffer.from("PLAINTEXT"), randomBytes(2_500_000)]);
    await page.goto(`${base}/m/vault`);
    await expect(page.getByRole("heading", { name: "Make your vault" })).toBeVisible();
    await shot(page, "52-vault-new");
    await page.getByLabel("Password for the vault").fill(PASSWORD);
    await page.getByLabel("Repeat it").fill(PASSWORD);
    await page.getByRole("button", { name: "Make the vault" }).click();
    await expect(page.getByText("Choose another password than the one you sign in with.")).toBeVisible();
    await page.getByLabel("Password for the vault").fill(secret);
    await page.getByRole("button", { name: "Make the vault" }).click();
    await expect(page.getByText("The two passwords are not the same.")).toBeVisible();
    await page.getByLabel("Repeat it").fill(secret);
    await page.getByRole("button", { name: "Make the vault" }).click();
    const code = (await page.getByLabel("Recovery code").innerText()).replace(/\s/g, "");
    expect(code).toMatch(/^([0-9A-Z]{4}-){7}[0-9A-Z]{4}$/);
    await expect(page.getByRole("button", { name: "Go to the vault" })).toBeDisabled();
    await shot(page, "53-vault-code");
    await page.getByLabel("I wrote all eight groups on paper").check();
    await page.getByRole("button", { name: "Go to the vault" }).click();

    await page.getByLabel("Files for the vault").setInputFiles([
      { name: "Passport scan.pdf", mimeType: "application/pdf", buffer: original },
      { name: "Rent – contract.txt", mimeType: "text/plain", buffer: Buffer.from("PLAINTEXT rent") },
    ]);
    const files = page.getByRole("list", { name: "Files in the vault" });
    await expect(files.getByRole("listitem")).toHaveCount(2);
    await expect(page.getByText("The originals are still where they were, unencrypted.")).toBeVisible();
    await page.waitForTimeout(1500); // The door swings open.
    await shot(page, "54-vault-open");
    const folder = join(dir, "data", "vault"), sealed = readdirSync(folder).filter((f) => f.endsWith(".sealed"));
    expect(sealed).toHaveLength(2);
    for (const f of readdirSync(folder)) expect(readFileSync(join(folder, f)).includes("PLAINTEXT"), f).toBe(false);

    const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Download Passport scan.pdf" }).click()]);
    expect(download.suggestedFilename()).toBe("Passport scan.pdf");
    expect(readFileSync(await download.path()).equals(original)).toBe(true);

    await page.getByRole("button", { name: "Delete Rent – contract.txt" }).click();
    await page.getByRole("button", { name: "Delete for good" }).click();
    await expect(files.getByRole("listitem")).toHaveCount(1);

    await page.getByRole("button", { name: "Lock it now" }).click();
    await expect(page.getByRole("heading", { name: "The vault is locked" })).toBeVisible();
    await expect(page.getByText("Passport scan.pdf")).toHaveCount(0);
    await page.waitForTimeout(1500);
    await shot(page, "55-vault-locked");
    await page.getByLabel("Vault password").fill("not the password");
    await page.getByRole("button", { name: "Open", exact: true }).click();
    await expect(page.getByText("That vault password is not correct.")).toBeVisible();
    await page.getByRole("button", { name: "I forgot the password" }).click();
    await page.getByLabel("Recovery code").fill(code.toLowerCase().replaceAll("-", " "));
    await page.getByLabel("New password for the vault").fill("a second vault password");
    await page.getByLabel("Repeat it").fill("a second vault password");
    await page.getByRole("button", { name: "Set the new password" }).click();
    await page.getByLabel("I wrote all eight groups on paper").check();
    await page.getByRole("button", { name: "Go to the vault" }).click();
    await expect(files).toContainText("Passport scan.pdf");
  });

  await test.step("deep link and mobile layout", async () => {
    await page.setViewportSize({ width: 375, height: 800 });
    for (const path of ["/", "/map", "/devices", "/manager", "/settings", "/audit", "/m/wearable", "/m/windows", "/m/network", "/m/threats", "/m/firewall", "/m/files", "/m/vault", "/m/drill", "/m/privacy", "/m/automation", "/m/analyst", "/m/forensics", "/m/reports"]) {
      await page.goto(base + path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await expect(page.locator("#main").getByText("Loading…", { exact: true })).toHaveCount(0);
      if (path === "/m/forensics") await expect(page.getByRole("slider", { name: "Moment" })).toBeVisible();
      if (path === "/m/reports") await expect(page.getByTitle("Security report")).toBeVisible();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      expect(overflow, `${path} scrolls sideways`).toBeLessThanOrEqual(0);
      if (path === "/") await shot(page, "07-mobile");
      if (path === "/m/network") await shot(page, "28-mobile-radar");
      if (path === "/m/firewall") await shot(page, "23-mobile-firewall");
      if (path === "/m/drill") await shot(page, "51-mobile-drill");
      if (path === "/m/vault") await shot(page, "56-mobile-vault");
      if (path === "/m/files") await shot(page, "42-mobile-files");
      if (path === "/m/privacy") await shot(page, "44-mobile-privacy");
      if (path === "/m/threats") await shot(page, "15-mobile-threats");
      if (path === "/m/forensics") await shot(page, "48-mobile-timeline");
      if (path === "/m/reports") await shot(page, "49-mobile-report");
      if (path === "/m/analyst") await shot(page, "27-mobile-analyst");
    }
    await page.setViewportSize({ width: 1280, height: 800 });
  });

  await test.step("revoke: reporting stops, the checks on the computer go on", async () => {
    await page.goto(`${base}/manager`);
    await page.getByRole("button", { name: "Revoke E2E machine" }).click();
    await page.getByLabel("Your password").fill("wrong");
    await page.getByRole("button", { name: "Revoke device" }).click();
    await expect(page.getByText("That password is not correct.")).toBeVisible();
    await shot(page, "08-revoke");
    await page.getByLabel("Your password").fill(PASSWORD);
    await page.getByRole("button", { name: "Revoke device" }).click();
    await expect(page.getByRole("button", { name: "Delete E2E machine and its data" })).toBeVisible();
    const local = async (...args: string[]) => (await run(join(bin, "sentinel-agent"), args, { env: agentEnv() })).stdout;
    await page.waitForTimeout(35_000); // Long enough for the agent to hear of it.
    expect(agent!.exitCode).toBeNull();
    expect(await local("status")).toContain("Running: yes, in a window");
    expect(await local("events", "--all")).toContain("First seen");
    const stopped = new Promise((done) => agent!.on("exit", done));
    agent!.kill();
    await stopped;
    await expect(run(join(bin, "sentinel-agent"), ["run", "--once"], { env: agentEnv() })).rejects.toThrow(/revoked/);
  });

  // After the revocation, so that only the stand-in looks for devices, and it asks nobody.
  await test.step("private lists are off, and show names, devices at home and hardware once wanted", async () => {
    await page.goto(`${base}/names`);
    await expect(page.getByText("The list of names is off")).toBeVisible();
    await page.getByRole("button", { name: "Turn on", exact: true }).click();
    const asked = page.getByRole("row", { name: /search\.example/ });
    await expect(asked.getByText("browser.exe")).toBeVisible({ timeout: 40_000 });
    await expect(page.getByText("No such name")).toBeVisible();
    await shot(page, "64-names");

    await page.goto(`${base}/home`);
    await page.getByRole("button", { name: "Turn on", exact: true }).click();
    const list = page.getByRole("list", { name: "Devices on Stand-in Wi-Fi" });
    await expect(list.getByText("Your router")).toBeVisible({ timeout: 40_000 });
    await page.getByRole("button", { name: "Name Device without a name, 192.168.1.20" }).click();
    await page.getByLabel("Name", { exact: true }).fill("Test phone");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(list.getByText("Test phone")).toBeVisible();
    await expect(list.getByText("Named by you")).toBeVisible();
    await shot(page, "65-home");
    await page.getByRole("button", { name: "Turn off and delete" }).click();
    await expect(page.getByText("Looking for devices is off")).toBeVisible();
    await expect(list).toBeHidden();

    await page.goto(`${base}/hardware`);
    await expect(page.getByRole("list", { name: "Disks" }).getByText("512 GB, SSD, SATA, Windows says: healthy")).toBeVisible();
    await shot(page, "66-hardware");

    await page.goto(`${base}/traffic`);
    await expect(page.getByRole("heading", { name: "Received" })).toBeVisible();
    await page.getByText("Every hour as a table").click();
    await expect(page.getByRole("table").getByRole("row").nth(1)).toBeVisible();
    await shot(page, "67-traffic");
  });

  await test.step("audit log verifies", async () => {
    await page.goto(`${base}/audit`);
    await page.getByRole("button", { name: "Verify log" }).click();
    await expect(page.getByText(/Log intact/)).toBeVisible();
    await expect(page.getByText("Revoked a device: E2E machine")).toBeVisible();
    await shot(page, "09-audit");
  });

  await test.step("sign out and back in", async () => {
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await page.goto(`${base}/devices`);
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await page.getByLabel("Username").fill("owner");
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("heading", { name: "Command Center" })).toBeVisible();
  });

  await test.step("a second step at sign-in asks for the code of the phone", async () => {
    await page.goto(`${base}/settings`);
    const panel = page.getByRole("region", { name: "Second step at sign-in" });
    await panel.getByRole("button", { name: "Turn on" }).click();
    await page.getByLabel("Your password").fill(PASSWORD);
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.getByRole("img", { name: /^Square code/ })).toBeVisible();
    await shot(page, "76-second-step");
    await page.getByText("I cannot scan it").click();
    const key = await page.getByRole("dialog").locator("p.font-mono").innerText();
    await page.getByLabel("The six digits the app shows now").fill(codeOf(key));
    await page.getByRole("button", { name: "Turn on" }).last().click();
    await expect(page.getByRole("list", { name: "Spare codes" }).getByRole("listitem")).toHaveCount(8);
    await page.getByRole("button", { name: "I wrote them down" }).click();
    await expect(panel.getByText("On. 8 of 8 spare codes are left.")).toBeVisible();

    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByLabel("Username").fill("owner");
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByLabel("Code from your authenticator app").fill("000000");
    await shot(page, "77-code");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByText(/That code is not correct/)).toBeVisible();
    await page.getByLabel("Code from your authenticator app").fill(codeOf(key, 1));
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("heading", { name: "Command Center" })).toBeVisible();
  });

  await test.step("nothing of it can be read from the disk", async () => {
    const files = readdirSync(join(dir, "data")).filter((f) => f.startsWith("sentinel.db"));
    expect(files.length).toBeGreaterThan(0);
    const bytes = Buffer.concat(files.map((f) => readFileSync(join(dir, "data", f))));
    for (const text of ["SQLite format", "Stand-in PC", "free-game.exe"]) expect(bytes.includes(text), text).toBe(false);
  });

  // Wrong passwords, wrong keys, private addresses and asking an AI that is not there are refused on purpose.
  const provoked = (p: string) => p.includes("status of 403") || (p.includes("status of 409") && (p.includes("/api/v1/actions") || p.endsWith("/api/v1/vault") || p.includes("/api/v1/analyst/answers"))) || (p.includes("status of 422") && (p.includes("/api/v1/intel/") || p.endsWith("/api/v1/analyst/online")));
  expect(problems.filter((p) => !provoked(p))).toEqual([]);
});
