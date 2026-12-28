// Real processes, real kills. Only keys whose port belongs to a fixture are ever shot.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { isServiceCgroup } from '../kill-9mm.mjs';
import { TOOL, alive, fixture, freePort, isOpen, sleep, start, stop, waitForOutput, win } from './fixtures/tools.mjs';

let tool;
let origin;
let token;

const api = async (route, body, headers = {}) => {
  const response = await fetch(origin + route, {
    method: body ? 'POST' : 'GET',
    headers: { 'x-token': token, ...(body && { 'content-type': 'application/json' }), ...headers },
    body: body && JSON.stringify(body),
  });
  return { status: response.status, ...(await response.json()) };
};
const list = async () => (await api('/api/list')).servers;

/** The list can come from a scan that began before the fixture did, so look a few times. */
async function find(port) {
  for (let i = 0; i < 20; i++) {
    const found = (await list()).filter((s) => s.ports.includes(port));
    if (found.length) {
      assert.equal(found.length, 1, 'one server, one entry');
      return found[0];
    }
    await sleep(150);
  }
  return assert.fail(`port ${port} never showed up`);
}
const shoot = (server) => api('/api/shoot', { key: server.key, confirm: 'infected' });

async function assertGone(pids, ports) {
  for (let i = 0; i < 40 && pids.some(alive); i++) await sleep(50);
  assert.deepEqual(pids.filter(alive), [], 'no process is left');
  for (const port of ports) assert.equal(await isOpen(port), false, `port ${port} is free`);
}

before(async () => {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  tool = spawn(process.execPath, [TOOL, '--no-open'], { stdio: ['ignore', 'pipe', 'pipe'], env, windowsHide: true });
  const [[, base, secret]] = await waitForOutput(tool, /(http:\/\/127\.0\.0\.1:\d+)\/\?t=(\w+)/g);
  origin = base;
  token = secret;
});
after(() => stop(tool?.pid));

describe('real servers', { concurrency: true }, () => {
  test('plain server: listed, asks first, then dies and frees the port', async (t) => {
    const server = await start(t, process.execPath, [fixture('plain.mjs')]);
    const entry = await find(server.port);
    assert.equal(entry.port, server.port);
    assert.ok(entry.ram > 5_000_000 && entry.age < 120, 'RAM and age look real');
    assert.equal(entry.state, 'infected');
    assert.equal((await api('/api/shoot', { key: entry.key })).result, 'confirm');
    assert.ok(alive(server.pid), 'the first shot never kills');
    const answer = await shoot(entry);
    assert.equal(answer.result, 'killed', answer.message);
    assert.match(answer.message, /is free/);
    await assertGone([server.pid], [server.port]);
    assert.notEqual((await api('/api/shoot', { key: entry.key, confirm: 'human' })).result, 'killed', 'it cannot be killed twice');
  });

  test('stubborn server: ignores SIGTERM and still dies', async (t) => {
    const server = await start(t, process.execPath, [fixture('stubborn.mjs')]);
    const answer = await shoot(await find(server.port));
    assert.equal(answer.result, 'killed', answer.message);
    await assertGone([server.pid], [server.port]);
  });

  test('npm run dev: the npm wrapper dies too', async (t) => {
    const server = await start(t, 'npm', ['run', 'dev'], { cwd: fixture('chain'), shell: win });
    const entry = await find(server.port);
    if (!win) assert.equal(entry.name, 'chain'); // Windows gives no folder for a relative path
    const answer = await shoot(entry);
    assert.equal(answer.result, 'killed', answer.message);
    await assertGone([server.pid, server.child.pid], [server.port]);
  });

  test('two ports, one process: one entry with both', async (t) => {
    const server = await start(t, process.execPath, [fixture('two-ports.mjs')], { ports: 2 });
    const entry = await find(server.port);
    assert.deepEqual(entry.ports, server.ports);
    const answer = await shoot(entry);
    assert.equal(answer.result, 'killed', answer.message);
    await assertGone([server.pid], server.ports);
  });

  test('two projects from the same terminal: killing one leaves the other', async (t) => {
    const [a, b] = await Promise.all([1, 2].map(() => start(t, process.execPath, [fixture('plain.mjs')])));
    assert.equal((await shoot(await find(a.port))).result, 'killed');
    await assertGone([a.pid], [a.port]);
    assert.ok(alive(b.pid));
    assert.ok(await isOpen(b.port));
  });

  test('in use: a yes for "not sure" is not enough', async (t) => {
    const server = await start(t, process.execPath, [fixture('plain.mjs')]);
    const socket = net.connect(server.port, '127.0.0.1');
    t.after(() => socket.destroy());
    socket.on('error', () => {});
    await new Promise((done) => socket.once('connect', done));
    let entry = await find(server.port);
    for (let i = 0; i < 10 && entry.state !== 'human'; i++) entry = await find(server.port);
    assert.equal(entry.state, 'human');
    for (const confirm of [undefined, 'infected', true]) {
      const answer = await api('/api/shoot', { key: entry.key, confirm });
      assert.deepEqual([answer.result, answer.state], ['confirm', 'human']);
    }
    assert.ok(alive(server.pid));
    assert.equal((await api('/api/shoot', { key: entry.key, confirm: 'human' })).result, 'killed');
    await assertGone([server.pid], [server.port]);
  });

  test('a server whose parent died is forgotten and takes one shot', async (t) => {
    const server = await start(t, process.execPath, [fixture('orphan.mjs')]);
    await assertGone([server.child.pid], []);
    let entry = await find(server.port);
    // Some CI machines run everything inside a systemd service. Then "not sure" is the right answer.
    const inService = process.platform === 'linux' && isServiceCgroup(readFileSync('/proc/self/cgroup', 'utf8'));
    const expected = inService ? 'infected' : 'zombie';
    for (let i = 0; i < 10 && entry.state !== expected; i++) entry = await find(server.port);
    assert.equal(entry.state, expected);
    const answer = inService ? await shoot(entry) : await api('/api/shoot', { key: entry.key });
    assert.equal(answer.result, 'killed', answer.message);
    await assertGone([server.pid], [server.port]);
  });

  test('a server that is already gone: says so', async (t) => {
    const server = await start(t, process.execPath, [fixture('plain.mjs')]);
    const entry = await find(server.port);
    stop(server.pid);
    await assertGone([server.pid], [server.port]);
    const answer = await shoot(entry);
    // Another test may have caused a newer scan by now. Then the key is simply unknown.
    if (answer.status === 200) assert.deepEqual([answer.result, answer.message], ['gone', 'It is already gone.']);
    else assert.equal(answer.status, 404);
  });

  test('bring it back: a package script in a folder with spaces starts on the same port', async (t) => {
    const folder = path.join(realpathSync(mkdtempSync(path.join(os.tmpdir(), 'kill 9mm '))), 'old café <b>portfolio'.replace(win ? /[<>]/g : /$^/, ''));
    const pack = path.join(folder, 'node_modules', 'fake-vite');
    const bin = path.join(folder, 'node_modules', '.bin');
    [pack, bin].forEach((dir) => mkdirSync(dir, { recursive: true }));
    t.after(() => rmSync(path.dirname(folder), { recursive: true, force: true, maxRetries: 20, retryDelay: 200 }));
    const port = await freePort();
    writeFileSync(path.join(folder, 'package.json'), JSON.stringify({ scripts: { dev: `fake-vite --port ${port}` } }));
    writeFileSync(path.join(pack, 'cli.mjs'), `
      import http from 'node:http';
      setTimeout(() => process.exit(), 120000);
      http.createServer((req, res) => res.end(String(process.pid)))
        .listen(${port}, '127.0.0.1', () => console.log('PID=' + process.pid + ' PORT=${port}'));`);
    writeFileSync(path.join(bin, 'fake-vite'), '#!/bin/sh\nexec node "$(dirname "$0")/../fake-vite/cli.mjs" "$@"\n');
    writeFileSync(path.join(bin, 'fake-vite.cmd'), '@ECHO off\r\nnode "%~dp0\\..\\fake-vite\\cli.mjs" %*\r\n');
    chmodSync(path.join(bin, 'fake-vite'), 0o755);

    const askPid = () => new Promise((resolve) => {
      http.get({ port, host: '127.0.0.1', agent: false }, (res) => {
        res.setEncoding('utf8').on('data', (text) => resolve(Number(text)));
      }).on('error', () => resolve(0));
    });
    t.after(async () => stop(await askPid()));

    const server = await start(t, 'npm', ['run', 'dev'], { cwd: folder, shell: win });
    const entry = await find(port);
    assert.equal(entry.name, path.basename(folder));
    assert.equal((await shoot(entry)).result, 'killed');
    await assertGone([server.pid, server.child.pid], [port]);

    const grave = (await api('/api/list')).graves.find((g) => g.key === entry.key);
    assert.equal(grave.canRevive, true);
    const back = await api('/api/revive', { key: entry.key });
    assert.equal(back.result, 'revived', back.message);
    const pid = await askPid();
    assert.ok(pid && pid !== server.pid, 'a new process has the port');
    assert.equal((await api('/api/revive', { key: entry.key })).status, 404, 'only once');

    let again = await find(port);
    for (let i = 0; i < 15 && again.state === 'human'; i++) { await sleep(200); again = await find(port); }
    assert.notEqual(again.key, entry.key);
    assert.equal((await shoot(again)).result, 'killed');
    await assertGone([pid], [port]);
  });

  test('a script called postgres-named is never listed and stays alive', async (t) => {
    const [hidden, shown] = await Promise.all(['postgres-named.mjs', 'plain.mjs'].map((name) => start(t, process.execPath, [fixture(name)])));
    await find(shown.port); // so the scan is new enough to include both
    assert.ok(!(await list()).some((s) => s.ports.includes(hidden.port)));
    assert.equal((await shoot(await find(shown.port))).result, 'killed');
    assert.ok(alive(hidden.pid));
    assert.ok(await isOpen(hidden.port));
  });

  test('the tool never lists itself', async () => {
    const own = Number(new URL(origin).port);
    assert.ok(!(await list()).some((s) => s.ports.includes(own)));
  });

  test('no token, wrong host, unknown key: refused', async () => {
    const own = new URL(origin);
    const status = (options) => new Promise((resolve, reject) => {
      http.get({ host: '127.0.0.1', port: own.port, path: '/api/list', ...options }, (res) => { res.resume(); resolve(res.statusCode); }).on('error', reject);
    });
    assert.equal(await status({}), 403);
    assert.equal(await status({ path: '/' }), 403);
    assert.equal(await status({ headers: { 'x-token': token, host: 'evil.example' } }), 403);
    assert.equal((await api('/api/shoot', { key: '0123456789abcdef', confirm: 'human' })).status, 404);
  });
});
