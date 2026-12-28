// What is shown, what is hidden, and which state it gets. All with fake process lists.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { buildServers, findCandidates, formatList } from '../kill-9mm.mjs';
import { NOW, fakeUnix, fakeWindows } from './fixtures/fake.mjs';

const build = (snap, more = {}) => buildServers(snap, { now: NOW, project: (dir) => dir, scripts: () => ['dev', 'start'], ...more });
const one = (snap, more) => {
  const servers = build(snap, more);
  assert.equal(servers.length, 1, `expected one server, got ${servers.map((s) => s.name)}`);
  return servers[0];
};
const pids = (server) => server.victims.map((v) => v.pid).sort((a, b) => a - b);

describe('never list', () => {
  const hiddenUnix = {
    'Claude Code': 'node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js',
    Codex: 'node /opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js',
    'MCP server from npx': 'node /Users/me/.npm/_npx/ab12/node_modules/.bin/playwright-mcp --port 8931',
    'MCP server that renamed itself': 'chrome-devtools-mcp',
    'MCP server on uvicorn': '/Users/me/api/.venv/bin/python /Users/me/api/.venv/bin/uvicorn mcp_server:app --port 8000',
    'MCP server as a module': 'python3 -m my_mcp.server',
    'AI gateway': 'python3 -m hermes_cli.main gateway run',
    'language server': 'node /Users/me/app/node_modules/.bin/typescript-language-server --stdio',
    'editor extension': 'node /Users/me/.vscode/extensions/some.tool-1.0/dist/server.js',
    'Claude plugin': 'node /Users/me/.claude/plugins/helper/server.js',
    'database in Node': 'node /Users/me/app/node_modules/embedded-postgres/dist/index.js',
    'database wrapper': 'node /Users/me/app/scripts/redis-dev.js',
    'notebook kernel': 'python3 -m ipykernel_launcher -f /tmp/kernel.json',
    'app with its own Node': '/Applications/Some Tool.app/Contents/Resources/node /Applications/Some Tool.app/Contents/Resources/server.js',
    'another copy of this tool': 'node /Users/me/.npm/_npx/ab12/node_modules/.bin/kill-9mm',
    'another copy of this tool, from source': 'node /Users/me/kill-9mm/kill-9mm.mjs --demo',
    'system script': '/usr/bin/python3 /usr/share/tool/daemon.py',
  };
  for (const [what, cmd] of Object.entries(hiddenUnix)) {
    test(`hidden: ${what}`, () => assert.deepEqual(build(fakeUnix([{ pid: 100, cmd, name: 'node' }], { listen: { 8000: 100 } })), []));
  }

  const shownUnix = [
    'node /Users/me/code/my-claude-app/server.js',
    'node /Users/me/code/my-claude-app/node_modules/.bin/vite',
    'node /Users/me/mcp-playground/node_modules/next/dist/bin/next dev',
    'node /Users/me/postgres-tutorial/index.js',
    'node /Users/me/kill-9mm/test/fixtures/plain.mjs',
    'node /Users/me/app/.claude/worktrees/fix-1/node_modules/.bin/vite',
    'node --import file:///Users/me/cursor-clone/node_modules/tsx/dist/loader.mjs src/index.ts',
    '/Users/me/codex-notes/.venv/bin/python /Users/me/codex-notes/.venv/bin/flask run',
    '/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python -m http.server 8000',
    'ruby bin/rails server', 'php -S localhost:8000 -t public', 'bun run server.ts', 'deno run -A main.ts',
  ];
  for (const cmd of shownUnix) {
    test(`shown: ${cmd}`, () => assert.equal(build(fakeUnix([{ pid: 100, cmd }], { listen: { 8000: 100 } })).length, 1));
  }

  test('Windows: folder names do not hide a project, program names do', () => {
    const shown = ['node "D:\\code\\my-claude-app\\node_modules\\vite\\bin\\vite.js"', 'node D:\\mcp-demo\\server.js', 'node server.js'];
    const hidden = ['node "C:\\Users\\me\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js"',
      'node C:\\Users\\me\\AppData\\Local\\npm-cache\\_npx\\1\\node_modules\\@playwright\\mcp\\cli.js',
      'node "C:\\Program Files\\Some App\\service.js"', 'node C:\\Users\\me\\.vscode\\extensions\\x\\server.js',
      'node "C:\\Users\\me\\AppData\\Local\\Programs\\Tool\\resources\\app\\server.js"'];
    for (const cmd of shown) assert.equal(build(fakeWindows([{ pid: 100, cmd }], { listen: { 8000: 100 } })).length, 1, cmd);
    for (const cmd of hidden) assert.equal(build(fakeWindows([{ pid: 100, cmd }], { listen: { 8000: 100 } })).length, 0, cmd);
  });

  test('started directly by an AI tool or editor: hidden. Through a shell: shown', () => {
    const claude = { pid: 200, cmd: 'claude' };
    const server = { pid: 202, cmd: 'node index.js' };
    const listen = { listen: { 8000: 202 } };
    assert.equal(build(fakeUnix([claude, { ...server, ppid: 200 }], listen)).length, 0);
    assert.equal(build(fakeUnix([claude, { pid: 201, ppid: 200, cmd: 'npm exec some-helper' }, { ...server, ppid: 201 }], listen)).length, 0);
    assert.equal(build(fakeUnix([claude, { pid: 201, ppid: 200, cmd: '/bin/zsh -c npm run dev' }, { ...server, ppid: 201 }], listen)).length, 1);
    const editor = { pid: 200, cmd: '/Applications/Visual Studio Code.app/Contents/MacOS/Code Helper (Plugin)' };
    assert.equal(build(fakeUnix([editor, { ...server, ppid: 200 }], listen)).length, 0);
    assert.equal(build(fakeUnix([editor, { pid: 201, ppid: 200, cmd: '/bin/zsh -l' }, { ...server, ppid: 201 }], listen)).length, 1);
    assert.equal(build(fakeWindows([{ pid: 200, exe: 'Code.exe', hours: 9 }, { ...server, ppid: 200 }], listen)).length, 0);
  });

  test('a server that this tool brought back stays visible', () => {
    const rows = [{ pid: 100, ppid: 90, cmd: 'npm run dev' }, { pid: 101, ppid: 100, cmd: 'node server.js' }];
    assert.deepEqual(pids(one(fakeUnix(rows, { listen: { 3000: 101 } }))), [100, 101]);
    assert.equal(one(fakeUnix([{ pid: 101, ppid: 90, cmd: 'node server.js' }], { listen: { 3000: 101 } })).state, 'infected');
  });

  test('other users, unknown owners, other programs and the tool with its terminal are never candidates', () => {
    assert.deepEqual(findCandidates(fakeUnix([{ pid: 100, cmd: 'node server.js', mine: false }, { pid: 101, cmd: 'nginx' }],
      { listen: { 1: 100, 2: 101, 3: 90, 4: 80, 5: 70, 6: 555, 7: 0 } })), []);
    assert.deepEqual(findCandidates(fakeWindows([{ pid: 100, cmd: 'node server.js', mine: false }, { pid: 101, cmd: 'node server.js', mine: null }],
      { listen: { 1: 100, 3: 90 } })), []);
    // A terminal that is itself a Node server, with the tool running inside it.
    const snap = fakeUnix([{ pid: 70, ppid: 1, cmd: 'node /Users/me/web-terminal/server.js' }], { listen: { 3000: 70 } });
    assert.deepEqual(findCandidates(snap), []);
  });
});

describe('state', () => {
  const server = (more) => ({ pid: 100, cmd: 'node server.js', ...more });
  const listen = { listen: { 3000: 100 } };

  test('the first matching rule wins', () => {
    assert.equal(one(fakeUnix([server()], listen)).state, 'infected', 'young');
    assert.equal(one(fakeUnix([server({ hours: 4 })], listen)).state, 'zombie', 'old and quiet');
    assert.equal(one(fakeUnix([server({ ppid: 1 })], listen)).state, 'zombie', 'parent is dead');
    assert.equal(one(fakeUnix([server({ ppid: 1, hours: 9 })], { ...listen, busy: [3000] })).state, 'human', 'in use wins over everything');
    assert.equal(one(fakeUnix([server({ ppid: 1, hours: 9 })], { ...listen, services: [100] })).state, 'infected', 'service wins over forgotten');
    assert.equal(one(fakeUnix([server({ ppid: 50, hours: 9 }), { pid: 50, ppid: 1, cmd: '/opt/run-api' }], { ...listen, services: [50] })).state, 'infected', 'under a service');
  });

  test('dead parent: also through a leftover "sh -c", and systemd --user on Linux', () => {
    const shell = { pid: 50, ppid: 1, cmd: '/bin/zsh -c node server.js' };
    assert.equal(one(fakeUnix([shell, server({ ppid: 50 })], listen)).state, 'zombie');
    assert.equal(one(fakeUnix([{ ...shell, cmd: '/bin/zsh -l' }, server({ ppid: 50 })], listen)).state, 'infected');
    const systemd = { pid: 50, ppid: 1, cmd: '/usr/lib/systemd/systemd --user' };
    assert.equal(one(fakeUnix([systemd, server({ ppid: 50 })], { ...listen, platform: 'linux' })).state, 'zombie');
  });

  test('pm2 keeps servers running on purpose', () => {
    const snap = fakeUnix([{ pid: 50, ppid: 1, cmd: 'PM2 v5.3.0: God Daemon (/Users/me/.pm2)' }, server({ ppid: 50, hours: 90 })], listen);
    assert.equal(one(snap).state, 'infected');
  });

  test('seen in use a moment ago: not forgotten yet', () => {
    const quiet = new Map();
    assert.equal(one(fakeUnix([server({ hours: 9 })], { ...listen, busy: [3000] }), { quiet }).state, 'human');
    assert.equal(one(fakeUnix([server({ hours: 9 })], listen), { quiet }).state, 'infected');
    assert.equal(one(fakeUnix([server({ hours: 9 })], listen), { quiet, now: NOW + 4 * 3600000 }).state, 'zombie');
  });

  test('Windows: dead parent, reused parent ID and services', () => {
    assert.equal(one(fakeWindows([server()], listen)).state, 'infected');
    assert.equal(one(fakeWindows([server({ ppid: 4444 })], listen)).state, 'zombie', 'the parent does not exist');
    assert.equal(one(fakeWindows([{ pid: 50, exe: 'notepad.exe', hours: 0.5 }, server({ ppid: 50 })], listen)).state, 'zombie', 'the parent is younger');
    const service = { pid: 50, ppid: 4, exe: 'nssm.exe', hours: 99, session: 0 };
    assert.equal(one(fakeWindows([service, server({ ppid: 50, hours: 90, session: 0 })], { ...listen, services: [50] })).state, 'infected');
    // Windows can start a terminal from a service. What runs in it is still a normal program.
    assert.equal(one(fakeWindows([service, server({ ppid: 50, hours: 90 })], { ...listen, services: [50] })).state, 'zombie');
  });
});

describe('grouping, names and what gets killed', () => {
  test('npm run dev on macOS: one entry, npm included, and it can come back', () => {
    const snap = fakeUnix([
      { pid: 100, cmd: 'npm run dev --port 4000', kb: 10 }, { pid: 101, ppid: 100, pgid: 100, cmd: 'sh -c vite', kb: 1 },
      { pid: 102, ppid: 101, pgid: 100, cmd: 'node /Users/me/shop/node_modules/.bin/vite --port 4000', kb: 100 },
      { pid: 103, ppid: 102, pgid: 100, cmd: '/Users/me/shop/node_modules/esbuild/bin/esbuild --service', kb: 1000 },
    ], { listen: { 4000: 102, 24678: 102 }, cwds: { 102: '/Users/me/shop', 100: '/Users/me/shop' } });
    const s = one(snap);
    assert.deepEqual([s.name, s.port, s.ports, s.ram], ['shop', 4000, [4000, 24678], 1111 * 1024]);
    assert.deepEqual(pids(s), [100, 101, 102, 103]);
    assert.deepEqual(s.revive, { pm: 'npm', script: 'dev', extra: ['--port', '4000'], cwd: '/Users/me/shop' });
  });

  test('npm run dev on Windows', () => {
    const snap = fakeWindows([
      { pid: 100, cmd: '"C:\\Program Files\\nodejs\\node.exe" "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js" run dev' },
      { pid: 101, ppid: 100, exe: 'cmd.exe', cmd: 'C:\\Windows\\system32\\cmd.exe /d /s /c vite' },
      { pid: 104, ppid: 101, exe: 'conhost.exe' },
      { pid: 102, ppid: 101, cmd: '"node" "D:\\my code\\old-portfolio\\node_modules\\.bin\\\\..\\vite\\bin\\vite.js"' },
      { pid: 103, ppid: 102, exe: 'esbuild.exe', mine: null },
    ], { listen: { 5173: 102 } });
    const s = one(snap);
    assert.equal(s.name, 'old-portfolio');
    assert.deepEqual([s.root, s.clean, pids(s)], [100, true, [100, 101, 102, 103]]);
    assert.deepEqual(s.revive, { pm: 'npm', script: 'dev', extra: [], cwd: 'D:\\my code\\old-portfolio' });
  });

  test('Windows: a stale parent ID never pulls a stranger into the kill', () => {
    const s = one(fakeWindows([{ pid: 100, cmd: 'node server.js', hours: 1 }, { pid: 200, ppid: 100, exe: 'winword.exe', hours: 50 }], { listen: { 3000: 100 } }));
    assert.deepEqual([pids(s), s.clean], [[100], false], 'clean is false, so taskkill /T is not used');
  });

  test('nodemon and Next.js: the parent that would restart it goes too', () => {
    const nodemon = fakeUnix([{ pid: 100, cmd: 'node /Users/me/api/node_modules/.bin/nodemon server.js' }, { pid: 101, ppid: 100, cmd: 'node server.js' }], { listen: { 3000: 101 } });
    assert.deepEqual(pids(one(nodemon)), [100, 101]);
    const next = fakeUnix([{ pid: 99, cmd: 'npm run dev' }, { pid: 100, ppid: 99, cmd: 'node /Users/me/web/node_modules/.bin/next dev' },
      { pid: 101, ppid: 100, cmd: 'next-server (v15.1.0)', name: 'node' }], { listen: { 3000: 101 } });
    assert.deepEqual(pids(one(next)), [99, 100, 101]);
  });

  test('two servers from one npm script: two entries, and the shared parent stays', () => {
    const servers = build(fakeUnix([
      { pid: 100, cmd: 'npm run dev' }, { pid: 101, ppid: 100, cmd: 'node /Users/me/x/node_modules/.bin/concurrently api web' },
      { pid: 102, ppid: 101, cmd: 'node api.js' }, { pid: 103, ppid: 101, cmd: 'node web.js' },
    ], { listen: { 3000: 102, 4000: 103 } }));
    assert.deepEqual(servers.map(pids).sort(), [[102], [103]]);
  });

  test('uvicorn --reload: parent and worker are one entry', () => {
    const s = one(fakeUnix([
      { pid: 100, cmd: '/Users/me/api/.venv/bin/python /Users/me/api/.venv/bin/uvicorn main:app --reload' },
      { pid: 101, ppid: 100, cmd: '/Users/me/api/.venv/bin/python -c from multiprocessing.resource_tracker import main' },
      { pid: 102, ppid: 100, cmd: '/Users/me/api/.venv/bin/python -c from multiprocessing.spawn import spawn_main' },
    ], { listen: { 8000: 100, 8001: 102 } }));
    assert.deepEqual([s.ports, pids(s)], [[8000, 8001], [100, 101, 102]]);
  });

  test('a database or AI tool started by a dev server is left alone', () => {
    const s = one(fakeUnix([
      { pid: 100, cmd: 'node dev.js' }, { pid: 101, ppid: 100, pgid: 100, cmd: '/opt/homebrew/bin/postgres -D data' },
      { pid: 102, ppid: 101, pgid: 100, cmd: 'postgres: writer' }, { pid: 103, ppid: 100, pgid: 100, cmd: 'claude' },
      { pid: 104, ppid: 100, pgid: 100, cmd: 'node worker.js' },
    ], { listen: { 3000: 100 } }));
    assert.deepEqual([pids(s), s.clean], [[100, 104], false]);
  });

  test('climbing stops at the terminal the tool runs in', () => {
    const snap = fakeUnix([{ pid: 80, ppid: 1, cmd: 'npm run everything' }, { pid: 100, ppid: 80, cmd: 'node server.js' }], { listen: { 3000: 100 } });
    assert.deepEqual(pids(one(snap)), [100]);
  });

  test('names: vague folders get their parent, odd characters are removed', () => {
    const name = (cwd, cmd = 'node server.js') => one(fakeUnix([{ pid: 100, cmd }], { listen: { 3000: 100 }, cwds: { 100: cwd } })).name;
    assert.equal(name('/Users/me/shop/web'), 'shop/web');
    assert.equal(name('/Users/me/old-portfolio'), 'old-portfolio');
    assert.equal(name('/Users/me/bad\u001b[2Jname\u202e'), 'bad[2Jname');
    assert.equal(name('/Users/me', 'python3 -m http.server'), 'http.server');
    assert.equal(name('/Users/me'), 'server.js');
  });

  test('bring back only works for scripts that exist, with safe arguments on Windows', () => {
    const snap = (cmd) => fakeUnix([{ pid: 100, cmd }, { pid: 101, ppid: 100, cmd: 'node server.js' }], { listen: { 3000: 101 }, cwds: { 100: '/Users/me/x', 101: '/Users/me/x' } });
    assert.equal(one(snap('npm run dev'), { scripts: () => [] }).revive, null);
    assert.equal(one(snap('npm exec serve')).revive, null);
    assert.deepEqual(one(snap('npm start')).revive.script, 'start');
    assert.deepEqual(one(snap('node /opt/pnpm/bin/pnpm.cjs dev -p 1')).revive, { pm: 'pnpm', script: 'dev', extra: ['-p', '1'], cwd: '/Users/me/x' });
    assert.deepEqual(one(snap('node /Users/me/x/.yarn/releases/yarn-4.1.0.cjs dev')).revive.pm, 'yarn');
    assert.deepEqual(one(snap('bun run dev')).revive.pm, 'bun');
    const evil = fakeWindows([{ pid: 100, cmd: 'node C:\\nodejs\\node_modules\\npm\\bin\\npm-cli.js run dev "x & calc.exe"' },
      { pid: 101, ppid: 100, cmd: 'node D:\\x\\server.js' }], { listen: { 3000: 101 } });
    assert.equal(one(evil).revive, null);
  });

  test('--list: long names are cut and an empty list says so', () => {
    const text = formatList([{ ports: [3000], port: 3000, name: 'x'.repeat(60), ram: 512e6, age: 777600, state: 'zombie' }]);
    assert.match(text, / x{29}\.\.\. +488 MB +9d +forgotten +http:\/\/localhost:3000$/);
    assert.equal(formatList([]), 'No dev servers running. Your laptop is clean.');
  });
});
