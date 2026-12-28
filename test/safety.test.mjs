// Tries to break the safety rules S1 to S7. Kills are only recorded here, never carried out.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { createApp, createBackend, createDemoBackend } from '../kill-9mm.mjs';
import { TOOL, sleep, win } from './fixtures/tools.mjs';
import { NOW, fakeUnix } from './fixtures/fake.mjs';

const EVIL = '<img src=x onerror=alert(1)>';

/** A backend whose system can be swapped at any time. */
function fakeBackend(first) {
  const state = { snap: first, kills: [], onKill: () => {}, reads: 0, most: 0, now: 0 };
  const backend = createBackend({
    async read() {
      state.most = Math.max(state.most, ++state.now);
      state.reads++;
      await sleep(5);
      state.now--;
      return state.snap;
    },
    cwds: async () => state.snap.cwds,
    async kill(target) { state.kills.push(target.victims.map((v) => v.pid)); state.onKill(target); },
    start: () => { throw new Error('nothing may start here'); },
    build: { now: NOW, project: (dir) => dir, scripts: () => ['dev'] },
    prep: { platform: 'darwin', self: 90, home: '/Users/me' },
  });
  return { state, backend };
}
const server = (more) => ({ pid: 4812, ppid: 1, cmd: 'node server.js', hours: 5, ...more });
const snapOf = (rows, listen = { 3000: 4812 }, more = {}) => fakeUnix(rows, { listen, cwds: { 4812: `/Users/me/${EVIL}` }, ...more });

describe('local server', () => {
  const fake = fakeBackend(snapOf([server()]));
  const app = createApp(fake.backend);
  let port;
  let key;

  const send = ({ method = 'POST', path = '/api/shoot', headers = {}, body, token = app.token } = {}) => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, agent: false,
      headers: { ...(token && { 'x-token': token }), ...(body !== undefined && { 'content-type': 'application/json' }), ...headers } }, (res) => {
      let text = '';
      res.on('data', (chunk) => { text += chunk; }).on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on('error', reject);
    req.end(body);
  });

  before(async () => {
    await new Promise((done) => app.server.listen(0, '127.0.0.1', done));
    port = app.server.address().port;
    key = JSON.parse((await send({ method: 'GET', path: '/api/list' })).text).servers[0].key;
  });
  after(() => app.server.close());

  test('S5: another origin, a wrong host and a missing token are refused', async () => {
    const body = JSON.stringify({ key });
    const attempts = {
      'other origin': { headers: { origin: 'https://evil.example' } },
      'origin null': { headers: { origin: 'null' } },
      'other port on localhost': { headers: { origin: 'http://localhost:3000' } },
      'wrong host': { headers: { host: `evil.example:${port}` } },
      'host without a port': { headers: { host: '127.0.0.1' } },
      'localhost instead of 127.0.0.1': { headers: { host: `localhost:${port}` } },
      'no token': { token: '' },
      'wrong token': { token: 'a'.repeat(48) },
      'token in the address only': { token: '', path: `/api/shoot?t=${app.token}` },
      'preflight from a website': { method: 'OPTIONS', token: '', headers: { origin: 'https://evil.example', 'access-control-request-headers': 'x-token' } },
    };
    for (const [what, attempt] of Object.entries(attempts)) {
      const answer = await send({ body, ...attempt });
      assert.equal(answer.status, 403, what);
      assert.equal(answer.headers['access-control-allow-origin'], undefined);
    }
    assert.equal((await send({ method: 'GET', path: '/', token: '' })).status, 403);
    assert.equal((await send({ method: 'GET', path: '/?t=wrong' })).status, 403);
    assert.deepEqual(fake.state.kills, []);
  });

  test('S3: process IDs, odd keys, huge bodies and broken JSON are refused', async () => {
    const attempts = [
      ['{"key":"4812"}', 400], ['{"key":4812}', 400], ['{"key":-1}', 400], ['{"key":"-1"}', 400], ['{"pid":4812}', 400],
      ['{"key":["4812"]}', 400], ['{"key":null}', 400], ['null', 400], ['[]', 400], ['{"key":', 400], ['', 400],
      ['{"key":"__proto__"}', 400], [JSON.stringify({ key: 'f'.repeat(16) }), 404], [JSON.stringify({ key, x: 'x'.repeat(200000) }), 413],
    ];
    for (const [body, status] of attempts) {
      const answer = await send({ body }).catch((error) => ({ status: error.code }));
      assert.ok([status, ...(status === 413 ? ['ECONNRESET', 'EPIPE'] : [])].includes(answer.status), `${body.slice(0, 40)} gave ${answer.status}`);
    }
    assert.equal((await send({ body: JSON.stringify({ key }), headers: { 'content-type': 'text/plain' } })).status, 415);
    assert.equal((await send({ method: 'GET' })).status, 404);
    assert.deepEqual(fake.state.kills, []);
  });

  test('a project named like HTML only travels as JSON, and the page blocks foreign scripts', async () => {
    const list = await send({ method: 'GET', path: '/api/list' });
    assert.match(list.headers['content-type'], /^application\/json/);
    assert.equal(JSON.parse(list.text).servers[0].name, EVIL);
    assert.deepEqual(Object.keys(JSON.parse(list.text).servers[0]).sort(), ['age', 'key', 'name', 'port', 'ports', 'ram', 'state', 'why'], 'no process ID, no folder');
    const page = await send({ method: 'GET', path: `/?t=${app.token}`, token: '' });
    assert.equal(page.status, 200);
    assert.ok(!page.text.includes(EVIL) && !page.text.includes(app.token));
    const policy = page.headers['content-security-policy'];
    assert.match(policy, /default-src 'none'/);
    assert.ok(!policy.includes('unsafe'));
    assert.equal(page.headers['referrer-policy'], 'no-referrer');
  });

  test('S5: it only listens on 127.0.0.1', async () => {
    assert.equal(app.server.address().address, '127.0.0.1');
    const outside = Object.values(os.networkInterfaces()).flat().find((a) => a.family === 'IPv4' && !a.internal);
    if (!outside) return;
    const reached = await new Promise((resolve) => {
      const socket = net.connect({ host: outside.address, port, timeout: 1500 });
      socket.on('connect', () => resolve(true)).on('error', () => resolve(false)).on('timeout', () => resolve(false));
      socket.on('close', () => socket.destroy());
    });
    assert.equal(reached, false);
  });
});

describe('every route', () => {
  const calls = [];
  const names = ['list', 'junk', 'extras', 'shoot', 'revive', 'scan', 'cancel', 'bury', 'unbury', 'empty', 'clean'];
  const tool = Object.fromEntries(names.map((name) => [name, async (...args) => { calls.push([name, ...args]); return {}; }]));
  const app = createApp(tool);
  const KEY = 'a'.repeat(16);
  const good = {
    'GET /api/list': null, 'GET /api/junk': null, 'GET /api/extras': null, 'POST /api/shoot': { key: KEY }, 'POST /api/revive': { key: KEY },
    'POST /api/scan': { folder: '/x' }, 'POST /api/bury': { key: KEY, confirm: true }, 'POST /api/unbury': { key: KEY }, 'POST /api/empty': { confirm: true }, 'POST /api/clean': { key: 'npm', confirm: true },
  };
  let port;
  const send = (route, body, headers = {}) => new Promise((resolve, reject) => {
    const [method, where] = route.split(' ');
    const all = { 'x-token': app.token, ...(body && { 'content-type': 'application/json' }), ...headers };
    for (const name of Object.keys(all)) if (all[name] === null) delete all[name];
    const req = http.request({ host: '127.0.0.1', port, method, path: where, agent: false, headers: all }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end(body ? JSON.stringify(body) : undefined);
  });
  before(async () => {
    await new Promise((done) => app.server.listen(0, '127.0.0.1', done));
    ({ port } = app.server.address());
  });
  after(() => app.server.close());

  test('S5: needs the token, the exact host and no foreign origin', async () => {
    const attacks = [{ 'x-token': null }, { 'x-token': 'x' }, { host: 'evil.example' }, { host: '127.0.0.1' }, { host: 'localhost' }, { origin: 'https://evil.example' }, { origin: 'null' }];
    for (const [route, body] of Object.entries(good)) {
      for (const headers of attacks) assert.equal(await send(route, body, headers), 403, `${route} ${JSON.stringify(headers)}`);
      if (body) assert.equal(await send(route, body, { 'content-type': 'text/plain' }), 415, route);
      const [method, where] = route.split(' ');
      assert.equal(await send(`${method === 'GET' ? 'POST' : 'GET'} ${where}`), 404, 'only with the right method');
    }
    for (const route of ['GET /api/constructor', 'GET /api/../etc/passwd', 'GET /kill-9mm.mjs', 'GET /api/', 'DELETE /api/junk']) assert.equal(await send(route), 404, route);
    assert.deepEqual(calls, [], 'the tool was never asked');
    for (const [route, body] of Object.entries(good)) assert.equal(await send(route, body), 200, route);
    assert.equal(calls.length, Object.keys(good).length);
  });

  test('S3: strange bodies never reach the tool, and only true counts as the second click', async () => {
    calls.length = 0;
    const keys = [undefined, 4812, -1, '4812', null, ['a'], {}, 'A'.repeat(16), `${KEY}/..`, '../../etc', '__proto__'];
    for (const route of ['POST /api/shoot', 'POST /api/revive', 'POST /api/bury', 'POST /api/unbury', 'POST /api/clean']) {
      for (const key of keys) assert.equal(await send(route, { key, confirm: true }), 400, `${route} ${JSON.stringify(key)}`);
    }
    for (const body of [{}, { folder: 7 }, { folder: ['/x'] }, { folder: null }, { path: '/x' }, { cancel: 'yes' }]) assert.equal(await send('POST /api/scan', body), 400);
    assert.equal(await send('POST /api/scan', { folder: 'x'.repeat(20000) }).catch(() => 413), 413);
    assert.deepEqual(calls, []);
    for (const confirm of ['true', 1, {}, [true], 'human']) {
      await send('POST /api/bury', { key: KEY, confirm });
      await send('POST /api/empty', { confirm });
      await send('POST /api/clean', { key: 'docker', confirm });
    }
    assert.ok(calls.length === 15 && calls.every((call) => call.at(-1) === false));
  });
});

describe('between the scan and the shot', () => {
  const first = async (backend) => (await backend.list()).servers[0].key;
  const cases = {
    'other command': [server({ cmd: 'node other.js' })],
    'other start time': [server({ hours: 1 })],
    'other user': [server({ mine: false })],
    'now a database': [server({ cmd: 'node /x/postgres.js' })],
    'no process at all': [],
  };
  for (const [what, rows] of Object.entries(cases)) {
    test(`S4: same process ID, ${what}: nothing is killed`, async () => {
      const { state, backend } = fakeBackend(snapOf([server()]));
      const key = await first(backend);
      state.snap = snapOf(rows);
      assert.equal((await backend.shoot(key, 'human')).result, 'gone');
      assert.deepEqual(state.kills, []);
    });
  }

  test('a forgotten server that is in use again needs a second click', async () => {
    const { state, backend } = fakeBackend(snapOf([server()]));
    const key = await first(backend);
    state.snap = snapOf([server()], { 3000: 4812 }, { busy: [3000] });
    const answer = await backend.shoot(key, '');
    assert.deepEqual([answer.result, answer.state], ['confirm', 'human']);
    assert.equal((await backend.shoot(key, 'infected')).result, 'confirm');
    assert.deepEqual(state.kills, []);
  });

  test('something else takes the port after the kill: says so', async () => {
    const { state, backend } = fakeBackend(snapOf([server()]));
    const key = await first(backend);
    state.onKill = () => { state.snap = snapOf([{ pid: 5000, cmd: 'node new.js' }], { 3000: 5000 }); };
    const answer = await backend.shoot(key, '');
    assert.equal(answer.result, 'killed');
    assert.match(answer.message, /is dead, but something else is now on port 3000\.$/);
  });

  test('a server that survives is not counted as a kill', async () => {
    const { backend } = fakeBackend(snapOf([server()]));
    const answer = await backend.shoot(await first(backend), '');
    assert.equal(answer.result, 'alive');
    assert.equal((await backend.list()).score.kills, 0);
  });

  test('never more than one scan at a time, and shots share scans', async () => {
    const rows = [1, 2, 3, 4, 5, 6].map((i) => ({ pid: 100 + i, ppid: 1, cmd: `node s${i}.js`, hours: 5 }));
    const { state, backend } = fakeBackend(fakeUnix(rows, { listen: { 1: 101, 2: 102, 3: 103, 4: 104, 5: 105, 6: 106 } }));
    const { servers } = await backend.list();
    state.reads = 0;
    await Promise.all([...servers.map((s) => backend.shoot(s.key, '')), backend.list(), backend.list()]);
    assert.equal(state.most, 1);
    assert.equal(state.kills.length, 6);
    assert.ok(state.reads <= 6, `${state.reads} scans for 6 shots`);
  });
});

describe('missing tools', () => {
  // Saying "your laptop is clean" when the search itself failed would be a lie.
  const list = (env) => spawnSync(process.execPath, [TOOL, '--list'], { encoding: 'utf8', env });

  test('macOS and Linux: one clear sentence and exit code 1', { skip: win && 'only for macOS and Linux' }, () => {
    const folder = mkdtempSync(path.join(os.tmpdir(), 'kill9mm-path-'));
    try {
      const nothing = list({ PATH: folder });
      assert.equal(nothing.status, 1);
      assert.match(nothing.stderr, /^kill -9mm needs [^\n]+\n$/);
      symlinkSync('/bin/ps', path.join(folder, 'ps'));
      const onlyPs = list({ PATH: folder });
      assert.equal(onlyPs.status, 1);
      assert.match(onlyPs.stderr, /^kill -9mm needs [^\n]*"lsof"[^\n]+\n$/);
    } finally {
      rmSync(folder, { recursive: true });
    }
  });

  test('Windows: blocked PowerShell gives one clear sentence', { skip: !win && 'only for Windows' }, async () => {
    const before = process.env.SystemRoot;
    process.env.SystemRoot = 'C:\\not-here';
    try {
      await assert.rejects(createBackend().list(), /^Error: kill -9mm needs PowerShell [^\n]+$/);
    } finally {
      process.env.SystemRoot = before;
    }
  });
});

describe('demo and source', () => {
  test('--demo works without ever looking at the system', async () => {
    const demo = createDemoBackend();
    const { servers } = await demo.list();
    const human = servers.find((s) => s.state === 'human');
    assert.equal((await demo.shoot(human.key, '')).result, 'confirm');
    assert.equal((await demo.shoot(human.key, 'human')).result, 'killed');
    assert.equal((await demo.revive(human.key)).result, 'revived');
    const source = createDemoBackend.toString();
    for (const word of ['process.', 'spawn', 'run(', 'fs.', 'readUnix', 'readWindows', 'readActivity', 'judge', 'wipe', 'runTool']) assert.ok(!source.includes(word), word);
  });

  test('S6 and S7: no network calls and no dependencies', () => {
    const source = readFileSync(new URL('../kill-9mm.mjs', import.meta.url), 'utf8');
    const pack = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    assert.deepEqual([pack.dependencies, pack.optionalDependencies, pack.peerDependencies], [undefined, undefined, undefined]);
    const imports = [...source.matchAll(/^import .* from '(.+)';$/gm)].map((m) => m[1]);
    assert.ok(imports.length > 5 && imports.every((name) => name.startsWith('node:')));
    assert.equal(/^const VERSION = '(.+)';$/m.exec(source)[1], pack.version, 'both files name the same version');
    // Rule: the only delete is wipe(), and Docker only gets two fixed commands.
    assert.ok(!/\.rm\(|rmSync|unlinkSync|rmdirSync|rm -rf|Remove-Item|recursive: true, force|rimraf/.test(source));
    assert.deepEqual([...source.matchAll(/'docker', \[([^\]]*prune[^\]]*)\]/g)].map((m) => m[1]), ["'builder', 'prune', '-f'", "'image', 'prune', '-f'"]);
    assert.equal(source.match(/prune/g).length, 2);
    assert.ok(!/node:(https|net|dgram|dns|tls|http2)|http\.(get|request)|WebSocket|sendBeacon|import\(/.test(source));
    assert.deepEqual([...source.matchAll(/\bfetch\(([^,)]*)/g)].map((m) => m[1]), ['path'], 'the page only calls its own server');
    const outside = [...source.matchAll(/https?:\/\/[^\s'"`$]+/g)].map((m) => m[0]).filter((u) => !/^http:\/\/(127\.0\.0\.1|localhost|www\.w3\.org)/.test(u));
    assert.deepEqual(outside, []);
  });
});
