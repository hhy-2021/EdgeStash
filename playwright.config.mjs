import { defineConfig } from '@playwright/test'

const baseURL = 'http://127.0.0.1:8791'
export default defineConfig({
  testDir: 'tests',
  testMatch: '*.spec.mjs',
  workers: 1,
  timeout: 60000,
  outputDir: 'test-results/ui',
  use: {
    baseURL,
    viewport: { width: 1320, height: 820 },
    channel: process.env.BROWSER_CHANNEL || undefined,
    screenshot: 'only-on-failure',
  },
  webServer: {
    command:
      'node node_modules/wrangler/bin/wrangler.js dev --local --ip 127.0.0.1 --port 8791 --inspector-port 9237 --var ADMIN_PASSWORD:temporary-ui-test --persist-to .wrangler/ui-test --show-interactive-dev-session=false',
    url: baseURL,
    env: { WRANGLER_SEND_METRICS: 'false', WRANGLER_HIDE_BANNER: 'true' },
  },
})
