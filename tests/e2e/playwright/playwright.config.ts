import { defineConfig } from '@playwright/test';
import * as fs from 'fs';

function resolveChromiumExecutable(): string | undefined {
  const candidates: string[] = [];
  const envBin = process.env.CHROME_BIN;
  if (envBin) {
    candidates.push(envBin);
    candidates.push(`${envBin}/chrome`, `${envBin}/chrome.exe`);
  }
  if (process.platform === 'linux') {
    candidates.push('/var/opt/chromium/chrome');
  }
  for (const p of candidates) {
    try {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) {
        return p;
      }
    } catch {
      // ignore inaccessible candidate
    }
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
