import { ChildProcess, spawn, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as http from 'http';
import * as https from 'https';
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

function probeAuthStatus(statusURL: string): Promise<boolean> {
  return new Promise((resolve) => {
    const mod = statusURL.startsWith('https://') ? https : http;
    const req = mod.get(
      statusURL,
      statusURL.startsWith('https://') ? { rejectUnauthorized: false } : {},
      (res) => {
        res.resume();
        resolve(Boolean(res.statusCode && res.statusCode >= 200 && res.statusCode < 300));
      }
    );
    req.on('error', () => resolve(false));
    req.setTimeout(1000, () => {
      req.destroy();
      resolve(false);
    });
  });
}

async function waitForHealth(baseURL: string, child: ChildProcess, logs: () => string): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`netping exited prematurely with code ${child.exitCode}:\n${logs()}`);
    }
    if (await probeAuthStatus(`${baseURL}/api/v1/auth/status`)) {
      return;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`timed out waiting for ${baseURL}/api/v1/auth/status:\n${logs()}`);
}

function generateSelfSignedCert(tmpDir: string): { certFile: string; keyFile: string } {
  const certFile = path.join(tmpDir, 'web-cert.pem');
  const keyFile = path.join(tmpDir, 'web-key.pem');
  const scriptFile = path.join(tmpDir, 'gen_cert.go');
  const goSrc = `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"time"
)

func main() {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		panic(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		panic(err)
	}
	cf, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	_ = pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = cf.Close()
	kf, err := os.OpenFile(os.Args[2], os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		panic(err)
	}
	_ = pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	_ = kf.Close()
}
`;
  fs.writeFileSync(scriptFile, goSrc, 'utf8');
  const res = spawnSync('go', ['run', scriptFile, certFile, keyFile], { encoding: 'utf8' });
  if (res.status !== 0) {
    throw new Error(`failed to generate self-signed TLS cert via go: ${res.stderr || res.stdout}`);
  }
  return { certFile, keyFile };
}

export async function startNetpingTriggerServer(options: {
  enableAuth?: boolean;
  enableTLS?: boolean;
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
  const scheme = options.enableTLS ? 'https' : 'http';
  const baseURL = `${scheme}://127.0.0.1:${port}${normalizedPrefix}`;
  const binPath = resolveBinaryPath();

  const args: string[] = [
    '--trigger-mode',
    '--listen',
    `127.0.0.1:${port}`,
    '--web-export-dir',
    exportDir,
    '--no-color',
  ];
  if (options.enableTLS) {
    const { certFile, keyFile } = generateSelfSignedCert(tmpDir);
    args.push('--web-tls-cert', certFile, '--web-tls-key', keyFile);
  }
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
