import { ChildProcess, spawn, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';

let autoBuiltBinary: string | null = null;

export interface ManagedServer {
  baseURL: string;
  tokenFile: string;
  exportDir: string;
  token: string;
  targetPort: number;
  stop: () => Promise<void>;
}

export async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close();
        reject(new Error('failed allocating ephemeral TCP port'));
        return;
      }
      const port = addr.port;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

export async function startEchoTCPTarget(): Promise<{ port: number; close: () => Promise<void> }> {
  const srv = net.createServer((sock) => {
    sock.on('data', (chunk) => {
      sock.write(chunk);
    });
  });
  await new Promise<void>((resolve, reject) => {
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = srv.address() as net.AddressInfo;
  return {
    port: addr.port,
    close: () => new Promise<void>((res) => srv.close(() => res())),
  };
}

function resolveBinaryPath(): string {
  if (process.env.NETPING_BIN && fs.existsSync(process.env.NETPING_BIN)) {
    return process.env.NETPING_BIN;
  }
  const repoRoot = path.resolve(__dirname, '..', '..', '..');
  const ext = process.platform === 'win32' ? '.exe' : '';
  const candidate = path.join(repoRoot, `netping${ext}`);
  if (fs.existsSync(candidate)) {
    return candidate;
  }
  if (autoBuiltBinary && fs.existsSync(autoBuiltBinary)) {
    return autoBuiltBinary;
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netping-pw-bin-'));
  const built = path.join(tmpDir, `netping${ext}`);
  const res = spawnSync('go', ['build', '-o', built, './cmd'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  if (res.status !== 0) {
    throw new Error(`failed to auto-build netping binary: ${res.stderr || res.stdout}`);
  }
  autoBuiltBinary = built;
  return built;
}

async function waitForHealth(baseURL: string, child: ChildProcess, logs: () => string): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`netping exited prematurely with code ${child.exitCode}:\n${logs()}`);
    }
    try {
      const resp = await fetch(`${baseURL}/api/v1/auth/status`);
      if (resp.ok) {
        return;
      }
    } catch {
      // retry until bound
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`timed out waiting for ${baseURL}/api/v1/auth/status:\n${logs()}`);
}

export async function startNetpingTriggerServer(options: {
  enableAuth?: boolean;
  sessionTimeoutSec?: number;
  urlPrefix?: string;
  extraArgs?: string[];
} = {}): Promise<ManagedServer> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netping-pw-'));
  const tokenFile = path.join(tmpDir, 'web_token');
  const exportDir = path.join(tmpDir, 'exports');
  fs.mkdirSync(exportDir, { recursive: true });

  const port = await getFreePort();
  const echoTarget = await startEchoTCPTarget();
  const rawPrefix = (options.urlPrefix || '').trim();
  const normalizedPrefix = rawPrefix ? '/' + rawPrefix.replace(/^\/+|\/+$/g, '') : '';
  const baseURL = `http://127.0.0.1:${port}${normalizedPrefix}`;
  const binPath = resolveBinaryPath();

  const args: string[] = [
    '--trigger-mode',
    '--listen',
    `127.0.0.1:${port}`,
    '--web-export-dir',
    exportDir,
    '--no-color',
  ];
  if (normalizedPrefix) {
    args.push('--url-prefix', normalizedPrefix);
  }
  if (options.enableAuth !== false) {
    args.push('--web-auth-token', '--token-file', tokenFile);
  }
  if (options.sessionTimeoutSec) {
    args.push('--session-timeout', String(options.sessionTimeoutSec));
  }
  if (options.extraArgs) {
    args.push(...options.extraArgs);
  }

  let combinedLogs = '';
  const child = spawn(binPath, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env },
  });
  child.stdout?.on('data', (d) => {
    combinedLogs += d.toString();
  });
  child.stderr?.on('data', (d) => {
    combinedLogs += d.toString();
  });

  try {
    await waitForHealth(baseURL, child, () => combinedLogs);
  } catch (err) {
    child.kill('SIGKILL');
    await echoTarget.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
    throw err;
  }

  let token = '';
  if (options.enableAuth !== false) {
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline && !fs.existsSync(tokenFile)) {
      await new Promise((r) => setTimeout(r, 50));
    }
    if (!fs.existsSync(tokenFile)) {
      child.kill('SIGKILL');
      await echoTarget.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
      throw new Error(`token file ${tokenFile} was not created:\n${combinedLogs}`);
    }
    token = fs.readFileSync(tokenFile, 'utf8').trim();
  }

  const stop = async () => {
    if (child.exitCode === null) {
      child.kill(process.platform === 'win32' ? undefined : 'SIGTERM');
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          if (child.exitCode === null) child.kill('SIGKILL');
          resolve();
        }, 2500);
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    await echoTarget.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };

  return {
    baseURL,
    tokenFile,
    exportDir,
    token,
    targetPort: echoTarget.port,
    stop,
  };
}
