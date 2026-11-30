import { defineConfig } from '@playwright/test';
import * as fs from 'fs';

function resolveChromiumExecutable(): string | undefined {
  const envBin = process.env.CHROME_BIN;
  if (envBin && fs.existsSync(envBin)) {
    return envBin;
  }
  if (process.platform === 'linux' && fs.existsSync('/var/opt/chromium/chrome')) {
    return '/var/opt/chromium/chrome';
  }
  return undefined;
}

const executablePath = resolveChromiumExecutable();

export default defineConfig({
  testDir: '.',
  testMatch: '*.spec.ts',
  timeout: 30_000,
  expect: {
    timeout: 8_000,
  },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [['list']],
  use: {
    headless: true,
    ignoreHTTPSErrors: true,
    trace: 'off',
    launchOptions: executablePath
      ? {
          executablePath,
          args: process.platform === 'linux' ? ['--no-sandbox'] : [],
        }
      : undefined,
  },
});
