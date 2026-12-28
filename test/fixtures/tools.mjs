// Helpers for the tests. Starting this file on its own does nothing.
import { spawn, spawnSync } from 'node:child_process';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

export const win = process.platform === 'win32';
export const TOOL = fileURLToPath(new URL('../../kill-9mm.mjs', import.meta.url));
export const fixture = (name) => fileURLToPath(new URL(name, import.meta.url));
export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

export function alive(pid) {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

/** Kills a process that a test started, with its children. */
export function stop(pid) {
  if (!pid || !alive(pid)) return;
  if (win) spawnSync('taskkill', ['/PID', String(pid), '/T', '/F']);
  else try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
}

/** Resolves with every match once the output has "count" of them. */
export function waitForOutput(child, pattern, count = 1) {
  return new Promise((resolve, reject) => {
    let text = '';
    const timer = setTimeout(() => reject(new Error(`No answer in time. Output so far: ${text}`)), 45_000);
    const read = (chunk) => {
      text += chunk;
      const found = [...text.matchAll(pattern)];
      if (found.length < count) return;
      clearTimeout(timer);
      resolve(found);
    };
    child.stdout.on('data', read);
    child.stderr?.on('data', (chunk) => { text += chunk; });
    child.on('error', reject);
  });
}

/** Starts a fixture and promises to clean it up when the test ends, passed or failed. */
export async function start(t, command, args, { ports = 1, ...options } = {}) {
  const env = { ...process.env, KILL9MM_FIXTURE: '1' };
  delete env.NODE_TEST_CONTEXT;
  const child = spawn(command, args, { env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, ...options });
  const pids = new Set([child.pid]);
  t.after(() => pids.forEach(stop));
  const found = await waitForOutput(child, /PID=(\d+) PORT=(\d+)/g, ports);
  found.forEach((m) => pids.add(Number(m[1])));
  return { child, pid: Number(found[0][1]), port: Number(found[0][2]), ports: found.map((m) => Number(m[2])).sort((a, b) => a - b) };
}

export function isOpen(port) {
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1');
    socket.on('connect', () => { socket.destroy(); resolve(true); });
    socket.on('error', () => resolve(false));
  });
}

export async function freePort() {
  const server = net.createServer();
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  const { port } = server.address();
  await new Promise((done) => server.close(done));
  return port;
}
