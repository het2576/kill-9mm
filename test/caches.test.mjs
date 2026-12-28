// Caches: only the exact commands we allow, and never a Docker on another computer.
// npm, pip and docker are fakes here that write down what they were asked.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { appName, createExtras, findInstall, isLocalDocker, parseDockerSize, safePath } from '../kill-9mm.mjs';
import { win } from './fixtures/tools.mjs';
import { fakeUnix, fakeWindows } from './fixtures/fake.mjs';

const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'kill9mm-caches-')));
after(() => fs.rmSync(base, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 }));
const MB = 1048576;
const LOCAL = win ? 'npipe:////./pipe/docker_engine' : 'unix:///var/run/docker.sock';

/** Fake tools with real cache folders. "docker" is the address of the current context, or '' when Docker is not there. */
function fakes({ docker = LOCAL, env = {}, rows = [], fail = '', activity } = {}) {
  const dir = fs.mkdtempSync(path.join(base, 'x-'));
  for (const folder of ['npm/_cacache', 'npm/_npx', 'pip/http']) {
    fs.mkdirSync(path.join(dir, folder), { recursive: true });
    fs.writeFileSync(path.join(dir, folder, 'data'), Buffer.alloc(2 * MB, 'x'));
  }
  const calls = [];
  const changes = () => calls.filter((c) => /clean|purge|prune/.test(c.line)).map((c) => c.line);
  let used = 500;
  const tool = async (name, args, more = {}) => {
    const line = [name, ...args].join(' ');
    calls.push({ line, env: more });
    if (fail && line.startsWith(fail)) return { code: 1, stdout: '' };
    if (line === 'npm config get cache') return { code: 0, stdout: `${path.join(dir, 'npm')}\n` };
    if (line === 'npm cache clean --force') fs.rmSync(path.join(dir, 'npm/_cacache'), { recursive: true });
    else if (line === 'pip3 cache dir') return { code: 0, stdout: `${path.join(dir, 'pip')}\n` };
    else if (line === 'pip3 cache purge') fs.rmSync(path.join(dir, 'pip/http'), { recursive: true });
    else if (name === 'docker') {
      if (!docker) throw new Error('not found');
      if (args[0] === 'context') return { code: 0, stdout: `${docker}\n` };
      if (args[0] === 'system') {
        return { code: 0, stdout: `{"Type":"Images","Size":"3GB","Reclaimable":"2.9GB (96%)"}\n{"Type":"Local Volumes","Size":"9GB","Reclaimable":"9GB"}\n{"Type":"Build Cache","Size":"${used}MB","Reclaimable":"${used}MB"}\n` };
      }
      if (args[0] === 'image' && args[1] === 'ls') return { code: 0, stdout: '20MB\n30MB\n' };
      if (args[0] === 'builder') used = 0;
    }
    return { code: 0, stdout: '' };
  };
  const score = { kills: 0, ram: 0, disk: 0 };
  const extras = createExtras({ tool, activity: activity ?? (async () => fakeUnix(rows)), score, env, win: false });
  return { dir, calls, changes, extras, score };
}

describe('caches', () => {
  test('sizes are measured, and looking cleans nothing', async () => {
    const { extras, changes } = fakes();
    const { caches } = await extras.extras();
    const sizes = Object.fromEntries(caches.map((c) => [c.key, c.size]));
    assert.ok(sizes.npm >= 2 * MB && sizes.npm < 2.2 * MB, 'only _cacache counts');
    assert.ok(sizes.pip >= 2 * MB && sizes.pip < 2.2 * MB);
    assert.equal(sizes.docker, 550e6, 'build cache and untagged images, not named images or volumes');
    assert.deepEqual(changes(), []);
  });

  test('S14: two clicks, and only the exact commands', async () => {
    const { extras, changes, calls, score } = fakes();
    await extras.extras();
    for (const key of ['npm', 'pip', 'docker']) {
      const first = await extras.clean(key, false);
      assert.equal(first.result, 'confirm');
      assert.match(first.message, /There is no undo\. Click again to do it\.$/);
    }
    assert.deepEqual(changes(), []);
    const freed = [];
    for (const key of ['npm', 'pip', 'docker']) {
      const answer = await extras.clean(key, true);
      assert.equal(answer.result, 'cleaned', answer.message);
      freed.push(answer.freed);
    }
    assert.deepEqual(changes(), ['npm cache clean --force', 'pip3 cache purge', 'docker builder prune -f', 'docker image prune -f']);
    assert.ok(freed[0] >= 2 * MB && freed[1] >= 2 * MB && freed[2] === 500e6, String(freed));
    assert.equal(score.disk, freed[0] + freed[1] + freed[2]);
    for (const { line } of calls) assert.ok(!/ -a\b|--all|--volumes|system prune|container prune|volume prune/.test(line), line);
    // Every prune goes to exactly the address that was checked.
    for (const c of calls.filter((x) => / prune /.test(x.line))) assert.deepEqual(c.env, { DOCKER_HOST: LOCAL, DOCKER_CONTEXT: '', BUILDX_BUILDER: 'default' });
  });

  test('S13: a Docker on another computer is never shown and never pruned', async () => {
    for (const setup of [
      { docker: 'tcp://10.0.0.5:2376' }, { docker: 'ssh://me@server' }, { docker: 'https://x' }, { docker: '' },
      { env: { DOCKER_HOST: 'ssh://me@server' } }, { env: { DOCKER_HOST: 'tcp://127.0.0.1:2375' } },
      { docker: 'ssh://me@server', env: { DOCKER_HOST: LOCAL } },
    ]) {
      const { extras, changes, calls } = fakes(setup);
      const { caches } = await extras.extras();
      assert.deepEqual(caches.map((c) => c.key), ['npm', 'pip'], JSON.stringify(setup));
      assert.equal((await extras.clean('docker', true)).status, 404);
      assert.deepEqual(changes(), []);
      assert.ok(!calls.some((c) => c.line.startsWith('docker system')), 'it is not even asked for its size');
    }
  });

  test('S13: a Docker that becomes remote between the two clicks is not pruned', async () => {
    const env = {};
    const { extras, changes } = fakes({ env });
    await extras.extras();
    env.DOCKER_HOST = 'ssh://me@server';
    assert.equal((await extras.clean('docker', true)).result, 'left');
    assert.deepEqual(changes(), []);
  });

  test('nothing is cleaned while an install runs, or when that cannot be checked', async () => {
    const running = fakes({ rows: [{ pid: 100, cmd: 'npm install express' }] });
    await running.extras.extras();
    const answer = await running.extras.clean('npm', true);
    assert.deepEqual([answer.result, answer.message], ['left', '"npm install express" is running. Wait until it is done, then try again.']);
    assert.deepEqual(running.changes(), []);
    const blind = fakes({ activity: async () => { throw new Error('blocked'); } });
    await blind.extras.extras();
    assert.equal((await blind.extras.clean('npm', true)).result, 'left');
    assert.deepEqual(blind.changes(), []);
  });

  test('unknown names and a failing command', async () => {
    const { extras, changes } = fakes({ fail: 'npm cache clean' });
    assert.equal((await extras.clean('npm', true)).status, 404, 'not before the list was shown');
    await extras.extras();
    for (const key of ['yarn', '__proto__', 'toString', '', undefined, '--all']) assert.equal((await extras.clean(key, true)).status, 404);
    assert.deepEqual(changes(), []);
    const answer = await extras.clean('npm', true);
    assert.deepEqual([answer.result, answer.freed], ['failed', 0]);
  });

  test('two at once are refused', async () => {
    const { extras } = fakes();
    await extras.extras();
    const [a, b] = await Promise.all([extras.clean('npm', true), extras.clean('pip', true)]);
    assert.deepEqual([a.result, b.status], ['cleaned', 409]);
  });

  test('real programs from PATH get the same words, but never one from node_modules', { skip: win && 'Windows only starts .exe files' }, async () => {
    const dir = fs.mkdtempSync(path.join(base, 'bin-'));
    const log = path.join(dir, 'log');
    const put = (folder, name, text) => {
      fs.mkdirSync(path.join(dir, folder), { recursive: true });
      fs.writeFileSync(path.join(dir, folder, name), `#!/bin/sh\necho "${folder} ${name} $*" >> "${log}"\n${text}\n`, { mode: 0o755 });
    };
    fs.mkdirSync(path.join(dir, 'npm/_cacache'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'npm/_cacache/data'), Buffer.alloc(2 * MB, 'x'));
    put('bin', 'npm', `[ "$1" = config ] && echo "${dir}/npm"; exit 0`);
    put('bin', 'pip3', 'exit 1');
    put('bin', 'pip', 'exit 1');
    put('bin', 'docker', `case "$1 $2" in "context inspect") echo ${LOCAL};; "system df") echo '{"Type":"Build Cache","Size":"5MB","Reclaimable":"5MB"}';; esac`);
    for (const name of ['npm', 'docker', 'pip3']) put('project/node_modules/.bin', name, 'exit 0');
    const old = process.env.PATH;
    process.env.PATH = `${dir}/project/node_modules/.bin:.:${dir}/bin:/usr/bin:/bin`;
    try {
      const extras = createExtras({ activity: async () => fakeUnix([]), env: {} });
      assert.deepEqual((await extras.extras()).caches.map((c) => c.key), ['npm', 'docker']);
      for (const key of ['npm', 'docker']) await extras.clean(key, true);
    } finally { process.env.PATH = old; }
    const lines = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.ok(lines.every((line) => line.startsWith('bin ')), 'nothing from node_modules');
    assert.deepEqual(lines.filter((line) => /clean|purge|prune/.test(line)), ['bin npm cache clean --force', 'bin docker builder prune -f', 'bin docker image prune -f']);
  });

  test('small parts', () => {
    assert.deepEqual(['1.2GB', '512MB', '10kB', '0B', '3.5TB', '2.9GB (96%)', '', 'N/A', undefined].map(parseDockerSize), [1.2e9, 512e6, 1e4, 0, 3.5e12, 2.9e9, 0, 0, 0]);
    assert.ok(isLocalDocker('unix:///x') && isLocalDocker('npipe:////./pipe/x') && !isLocalDocker('') && !isLocalDocker('unix://') && !isLocalDocker('tcp://localhost') && !isLocalDocker(' unix:///x'));
    assert.deepEqual(safePath('/a/node_modules/.bin:/usr/bin:.::bin:/b/node_modules', false), ['/usr/bin']);
    assert.deepEqual(safePath('"C:\\Program Files\\Git\\cmd";C:\\x\\node_modules\\.bin;.;tools', true), ['C:\\Program Files\\Git\\cmd']);
    const busy = (cmd) => findInstall(fakeUnix([{ pid: 100, cmd }]));
    for (const cmd of ['npm ci', 'pnpm add x', 'yarn', 'yarn install', 'npm run build', 'npm run build:prod', 'bun install', 'pip3 install x', 'python3 -m pip install x', 'docker build .', 'docker compose up --build', 'docker buildx build .',
      'node /usr/local/lib/node_modules/npm/bin/npm-cli.js install']) assert.ok(busy(cmd), cmd);
    for (const cmd of ['npm run dev', 'yarn dev', 'node install.js', 'pip3 list', 'docker ps', 'vim install']) assert.equal(busy(cmd), '', cmd);
    assert.equal(findInstall(fakeWindows([{ pid: 100, exe: 'pip3.exe', cmd: '"C:\\Python\\Scripts\\pip3.exe" install x' }])), 'pip install');
    assert.ok(findInstall(fakeWindows([{ pid: 100, exe: 'node.exe', cmd: '"C:\\Program Files\\nodejs\\node.exe" "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js" install' }])));
  });

  test('apps: one row per app, top 6, above 200 MB, and no way to close them', async () => {
    const helper = (n) => `/Applications/Big Browser.app/Contents/Frameworks/Helper ${n}.app/Contents/MacOS/Helper`;
    const rows = [1, 2, 3].map((n) => ({ pid: 100 + n, cmd: helper(n), kb: 150 * 1024 }));
    for (let i = 0; i < 8; i++) rows.push({ pid: 200 + i, cmd: `/usr/bin/tool${i}`, kb: (190 + i * 10) * 1024 });
    const { extras } = fakes({ rows });
    const { apps } = await extras.extras();
    assert.deepEqual(apps.map((a) => [a.name, Math.round(a.ram / MB)]), [['Big Browser', 450], ['tool7', 260], ['tool6', 250], ['tool5', 240], ['tool4', 230], ['tool3', 220]]);
    assert.deepEqual(Object.keys(apps[0]), ['name', 'ram']);
    assert.equal(appName({ cmd: 'C:\\x\\chrome.exe', name: 'chrome' }), 'chrome');
  });
});
