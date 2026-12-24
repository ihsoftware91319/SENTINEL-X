import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "e2e",
  timeout: 60_000,
  workers: 1,
  reporter: "list",
  // The island needs WebGL, which a computer without a graphics card draws in software. Its first picture can then
  // keep the page busy for more than the usual 5 seconds.
  expect: { timeout: 20_000 },
  use: { trace: "retain-on-failure", launchOptions: { args: ["--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist"] } },
});
