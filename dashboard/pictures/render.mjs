// Renders the still pictures of the island: `node pictures/render.mjs OUT` in the folder dashboard writes PNG files into OUT.
// They were then saved as WebP: the landmarks in dashboard/public/island, the turntable in the assets of the phone app.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "@playwright/test";

const out = process.argv[2], only = process.argv[3];
if (!out) throw new Error("Say where the pictures go.");
mkdirSync(out, { recursive: true });
const work = mkdtempSync(join(tmpdir(), "island-"));
execFileSync("npx", ["rolldown", "pictures/scene.ts", "--file", join(work, "scene.js"), "--format", "iife", "--tsconfig", "tsconfig.json"], { stdio: ["ignore", "ignore", "inherit"] });
const browser = await chromium.launch({ args: ["--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist"] });
const open = async (width, height) => {
  const page = await browser.newPage({ viewport: { width, height }, reducedMotion: "reduce" });
  page.on("pageerror", (e) => { throw e; });
  await page.setContent("<style>body{margin:0;background:#000}#host{position:fixed;inset:0}canvas{display:block;width:100%;height:100%}.pin{display:none}</style><div id=host></div>");
  await page.addScriptTag({ content: readFileSync(join(work, "scene.js"), "utf8") });
  return page;
};
const save = (page, name) => page.screenshot({ path: join(out, `${name}.png`) });
if (only !== "phone") {
  const page = await open(1800, 620);
  for (const spot of ["network", "firewall", "files", "presence", "apps", "threats", "analyst", "devices"]) {
    await page.evaluate((s) => window.landmark(s), spot);
    await page.waitForTimeout(900);
    await save(page, spot);
  }
}
if (only !== "landmarks") {
  const page = await open(840, 1092);
  for (const part of ["whole", "cracked", "broken"]) { await page.evaluate((p) => window.phone(p, 0), part); await save(page, `phone-${part}`); }
  for (const part of ["evening", "alarm"]) for (let n = 0; n < 48; n++) {
    await page.evaluate(([p, t]) => window.phone(p, t), [part, n * 7.5]);
    await save(page, `phone-${part}-${String(n).padStart(2, "0")}`);
  }
}
await browser.close();
rmSync(work, { recursive: true });
