import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  workers: 1,
  fullyParallel: false,
  use: {
    baseURL: "http://127.0.0.1:5174",
    browserName: "chromium",
    trace: "retain-on-failure",
    ...(process.env.PLAYWRIGHT_CHANNEL
      ? { channel: process.env.PLAYWRIGHT_CHANNEL }
      : {}),
  },
  webServer: [
    {
      command: "node tests/verification-lab-server.mjs",
      url: "http://127.0.0.1:8013/.well-known/api-guardian-lab",
      reuseExistingServer: false,
    },
    {
      command: "node tests/lab-server.mjs",
      url: "http://127.0.0.1:8012/health",
      reuseExistingServer: false,
    },
    {
      command: "node tests/backend-server.mjs",
      url: "http://127.0.0.1:8010/health",
      reuseExistingServer: false,
    },
    {
      command:
        "node node_modules/vite/bin/vite.js --host 127.0.0.1 --port 5174",
      url: "http://127.0.0.1:5174",
      env: { BACKEND_URL: "http://127.0.0.1:8010" },
      reuseExistingServer: false,
    },
  ],
});
