import { defineConfig, devices } from "@playwright/test";

const liveURL = process.env.PW_LIVE_BASE_URL;
if (liveURL && !/^http:\/\/127\.0\.0\.1:\d+\/?$/.test(liveURL)) {
  throw new Error(
    "The approval integration project requires a local test server URL",
  );
}

export default defineConfig({
  testDir: "./tests/browser",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  workers: process.env.CI ? 2 : undefined,
  reporter: [["list"], ["html", { open: "never" }]],
  outputDir: "test-results",
  use: {
    baseURL: liveURL || "http://127.0.0.1:4178",
    channel: process.env.PW_BROWSER_CHANNEL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    reducedMotion: "reduce",
    viewport: { width: 1440, height: 1000 },
  },
  projects: liveURL
    ? [
        {
          name: "live-approvals",
          testMatch: "**/live/approvals.spec.ts",
          use: { ...devices["Desktop Chrome"] },
        },
      ]
    : [
        {
          name: "chromium",
          testIgnore: "**/live/**",
          use: { ...devices["Desktop Chrome"] },
        },
      ],
  webServer: liveURL
    ? undefined
    : {
        command: "npm run dev -- --host 127.0.0.1 --port 4178 --strictPort",
        url: "http://127.0.0.1:4178",
        reuseExistingServer: false,
      },
});
