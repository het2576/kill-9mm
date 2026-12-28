// Junk: what is found, what is left alone, and that nothing important can ever be deleted.
// Everything happens in a temp folder that this file makes itself.
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { createJunk, inWorkspace, whoUses, whyNotSearch } from '../kill-9mm.mjs';
import { TOOL, stop, win } from './fixtures/tools.mjs';
import { fakeUnix, fakeWindows } from './fixtures/fake.mjs';

// The tool refuses AppData and /var, so the usual temp folder does not work on every system.
const TEMP = fs.realpathSync.native(win ? os.homedir() : '/tmp');
const base = fs.mkdtempSync(path.join(TEMP, 'kill9mm-junk-'));
const cleanUp = [];
after(() => {
  cleanUp.forEach((work) => work());
  fs.rmSync(base, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 });
});

const BIG = Buffer.alloc(1.5 * 1024 * 1024, 'x');
const DAY = 86400000;
const GRAVEYARD = '.kill-9mm-graveyard';
const linkFolder = (target, at) => fs.symlinkSync(target, at, win ? 'junction' : 'dir');

function write(root, files) {
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, typeof content === 'object' && !Buffer.isBuffer(content) ? JSON.stringify(content) : content);
  }
}
/** Sets the date of every file, without following links. */
function age(folder, days = 90) {
  const time = new Date(Date.now() - days * DAY);
  for (const entry of fs.readdirSync(folder, { withFileTypes: true })) {
    const full = path.join(folder, entry.name);
    if (entry.isDirectory()) age(full, days);
    else if (entry.isFile()) fs.utimesSync(full, time, time);
  }
}
/** Every file below a folder with its content, and links as links. */
function picture(folder) {
  const out = {};
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const name = path.relative(folder, full);
      if (entry.isSymbolicLink()) out[name] = `link to ${fs.readlinkSync(full)}`;
      else if (entry.isDirectory()) walk(full);
      else out[name] = createHash('sha256').update(fs.readFileSync(full)).digest('hex');
    }
  };
  walk(folder);
  return out;
}
let count = 0;
function newRoot(name = 'root') {
  const root = path.join(base, `${name}-${++count}`);
  fs.mkdirSync(root);
  return root;
}
const PROJECT = { 'package.json': { name: 'x' }, 'package-lock.json': '{"lockfileVersion":3}', 'index.js': '1', 'node_modules/left-pad/package.json': '{}', 'node_modules/left-pad/big.js': BIG };
const CACHE_TAG = 'Signature: 8a477f597d28d172789f06886806bc55\n';

async function scan(root, options) {
  const junk = createJunk(options);
  const answer = await junk.scan(root);
  assert.equal(answer.result, 'started', answer.error);
  await junk.finished();
  const result = await junk.junk();
  assert.equal(result.scanning, false);
  assert.equal(result.warning, '');
  return { junk, ...result };
}
/** Makes one old project, scans and buries its node_modules. */
async function buried(files = {}, options) {
  const root = newRoot();
  write(root, Object.fromEntries(Object.entries({ ...PROJECT, ...files }).map(([name, content]) => [`old-site/${name}`, content])));
  age(root);
  const found = await scan(root, options);
  assert.equal(found.items.length, 1, JSON.stringify(found.left));
  const project = path.join(root, 'old-site');
  return { root, project, target: path.join(project, 'node_modules'), key: found.items[0].key, ...found };
}

describe('finding junk', () => {
  test('only the real junk is listed, and every trap shows its reason', async () => {
    const root = newRoot('projects');
    const outside = newRoot('outside');
    const put = (name, files) => write(root, Object.fromEntries(Object.entries(files).map(([file, content]) => [`${name}/${file}`, content])));
    // real junk
    put('old-site', PROJECT);
    put('shop', { 'package.json': { workspaces: ['packages/*'] }, 'yarn.lock': 'x', 'packages/web/package.json': '{}', 'packages/web/node_modules/a/package.json': '{}', 'packages/web/node_modules/a/big.js': BIG });
    put('rusty', { 'Cargo.toml': '', 'Cargo.lock': '', 'src/main.rs': '', 'target/CACHEDIR.TAG': CACHE_TAG, 'target/debug/app': BIG });
    put('next-app', { 'package.json': { dependencies: { next: '15' } }, '.next/cache/x': BIG });
    put('snake', { 'main.py': '', '.mypy_cache/CACHEDIR.TAG': CACHE_TAG, '.mypy_cache/x.json': BIG });
    // traps
    put('no-lock', { ...PROJECT, 'package-lock.json': '' });
    put('broken-package', { ...PROJECT, 'package.json': '{ "name": ' });
    put('in-git', PROJECT);
    put('personal-folder', { ...PROJECT, 'node_modules/my-notes/diary.txt': 'dear diary' });
    put('loose-file', { ...PROJECT, 'node_modules/todo.txt': 'buy milk' });
    put('scoped-loose-file', { ...PROJECT, 'node_modules/@me/todo.txt': 'buy milk' });
    put('own-git', { ...PROJECT, 'node_modules/left-pad/.git/HEAD': 'ref' });
    put('deep-git', { ...PROJECT, 'node_modules/left-pad/lib/.git': 'gitdir: x' });
    put('running', { ...PROJECT, 'server.mjs': 'setTimeout(() => process.exit(), 120000); console.log("up");' });
    put('used-today', PROJECT);
    put('build-today', { ...PROJECT, '.next/trace': 'x' });
    put('linked', { 'package.json': '{}', 'package-lock.json': 'x' });
    put('loop', { 'a/b.txt': 'x' });
    put('normal-target', { 'target/photos/me.jpg': BIG, 'target/old-site/index.js': '1' });
    put('no-marker', { 'Cargo.toml': '', 'Cargo.lock': '', 'target/x': BIG });
    put('not-next', { 'package.json': '{}', '.next/x': BIG });
    put('fake-parent', { 'package.json': '{}', 'package-lock.json': 'x', 'child/package.json': '{}', 'child/node_modules/a/package.json': '{}', 'child/node_modules/a/b.js': BIG });
    put('not-a-member', { 'package.json': { workspaces: ['packages/*', '!packages/legacy'] }, 'yarn.lock': 'x', 'packages/legacy/package.json': '{}', 'packages/legacy/node_modules/a/package.json': '{}', 'packages/legacy/node_modules/a/b.js': BIG });
    put('busy-shop', { 'package.json': { workspaces: ['packages/*'] }, 'yarn.lock': 'x', 'packages/web/package.json': '{}', 'packages/web/node_modules/a/package.json': '{}', 'packages/web/node_modules/a/big.js': BIG, 'packages/api/index.js': '1' });
    // never even looked at
    put('dist', PROJECT);
    put('.hidden', PROJECT);
    put('venv', { 'pyvenv.cfg': '', ...PROJECT });
    put('tiny', { ...PROJECT, 'node_modules/left-pad/big.js': 'x' });
    write(outside, PROJECT);
    age(root);
    age(outside);
    linkFolder(path.join(outside, 'node_modules'), path.join(root, 'linked', 'node_modules'));
    linkFolder(root, path.join(root, 'loop', 'a', 'back'));
    linkFolder(outside, path.join(root, 'loop', 'elsewhere'));
    for (const args of [['init', '-q'], ['add', '-f', '.']]) execFileSync('git', args, { cwd: path.join(root, 'in-git'), stdio: 'ignore' });
    age(path.join(root, 'in-git'));
    fs.writeFileSync(path.join(root, 'used-today', 'index.js'), '2');
    fs.writeFileSync(path.join(root, 'build-today', '.next', 'trace'), 'y');
    fs.writeFileSync(path.join(root, 'busy-shop', 'packages', 'api', 'index.js'), '2');
    const server = spawn(process.execPath, ['server.mjs'], { cwd: path.join(root, 'running'), stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
    cleanUp.push(() => stop(server.pid));
    await new Promise((done) => server.stdout.once('data', done));

    const before = picture(root);
    const { items, left, small } = await scan(root);
    assert.deepEqual(picture(root), before, 'looking changes nothing');
    assert.deepEqual(items.map((i) => i.path).sort(), ['next-app/.next', 'old-site/node_modules', 'rusty/target', 'shop/packages/web/node_modules', 'snake/.mypy_cache']);
    for (const item of items) {
      assert.ok(item.days >= 89 && item.days <= 91, `${item.path}: ${item.days} days`);
      assert.ok(item.size >= BIG.length && item.size < BIG.length * 1.2, `${item.path}: ${item.size}`);
    }
    assert.equal(small, 1, 'tiny is only counted');
    const reasons = Object.fromEntries(left.map((l) => [l.path, l.reason]));
    const expected = {
      'no-lock/node_modules': /no lockfile/,
      'broken-package/node_modules': /package\.json next to it is missing or cannot be read/,
      'in-git/node_modules': /Git has files from it/,
      'personal-folder/node_modules': /my-notes has no package\.json/,
      'loose-file/node_modules': /loose file in it: todo\.txt/,
      'scoped-loose-file/node_modules': /loose file in it: @me\/todo\.txt/,
      'own-git/node_modules': /left-pad has its own \.git/,
      'deep-git/node_modules': /lib has its own \.git/,
      'running/node_modules': /^node is running in this project/,
      'used-today/node_modules': /index\.js changed today/,
      'build-today/node_modules': /trace changed today/,
      'build-today/.next': /does not use next/,
      'linked/node_modules': /It is a link/,
      'normal-target/target': /no Cargo\.toml/,
      'no-marker/target': /no cache marker/,
      'not-next/.next': /does not use next/,
      'fake-parent/child/node_modules': /no lockfile/,
      'not-a-member/packages/legacy/node_modules': /no lockfile/,
      'busy-shop/packages/web/node_modules': /index\.js changed today/,
    };
    assert.deepEqual(Object.keys(reasons).sort(), Object.keys(expected).sort());
    for (const [where, reason] of Object.entries(expected)) assert.match(reasons[where], reason, where);
  });

  test('files shared with a package store are not counted', async () => {
    const root = newRoot();
    const store = newRoot('store');
    write(store, { 'a.js': BIG, 'b.js': BIG });
    write(root, { 'linked/package.json': '{}', 'linked/pnpm-lock.yaml': 'x', 'linked/node_modules/a/package.json': '{}', 'linked/node_modules/own/package.json': '{}', 'linked/node_modules/own/c.js': BIG });
    fs.linkSync(path.join(store, 'a.js'), path.join(root, 'linked/node_modules/a/a.js'));
    fs.linkSync(path.join(root, 'linked/node_modules/own/c.js'), path.join(root, 'linked/node_modules/own/d.js'));
    write(root, { 'cloned/package.json': '{}', 'cloned/pnpm-lock.yaml': 'x', 'cloned/node_modules/.modules.yaml': { storeDir: store }, 'cloned/node_modules/a/package.json': '{}', 'cloned/node_modules/a/a.js': BIG });
    age(root);
    const { items, left } = await scan(root);
    assert.deepEqual(items.map((i) => i.path), ['linked/node_modules']);
    assert.ok(items[0].size >= BIG.length && items[0].size < BIG.length * 1.2, 'the store file is not counted, the double name counts once');
    assert.match(left.find((l) => l.path === 'cloned/node_modules').reason, /shared with a package store/);
  });

  test('a project cannot make git run its own command', async () => {
    const { root } = await buried();
    const project = path.join(root, 'evil');
    const proof = path.join(base, 'fsmonitor-ran');
    write(root, Object.fromEntries(Object.entries(PROJECT).map(([k, v]) => [`evil/${k}`, v])));
    execFileSync('git', ['init', '-q'], { cwd: project });
    execFileSync('git', ['config', 'core.fsmonitor', `echo ran > "${proof.replaceAll('\\', '/')}"; false`], { cwd: project });
    age(project);
    await scan(root);
    assert.equal(fs.existsSync(proof), false);
  });

  test('cancel stops early and keeps the tool usable', async () => {
    const { root, junk } = await buried();
    await junk.scan(root);
    await junk.cancel();
    await junk.finished();
    assert.equal((await junk.junk()).stopped, true);
    await junk.scan(root);
    await junk.finished();
    assert.equal((await junk.junk()).items.length, 1);
  });

  test('S15: when it cannot see what is running, everything is left alone', async () => {
    const { root } = await buried();
    const junk = createJunk({ activity: async () => { throw new Error('blocked'); } });
    await junk.scan(root);
    await junk.finished();
    const { items, warning } = await junk.junk();
    assert.deepEqual(items, []);
    assert.ok(warning);
  });

  test('S12: folders that are never searched, on all three systems', () => {
    const mac = { home: '/Users/me' };
    const linux = { home: '/home/me' };
    const windows = { home: 'C:\\Users\\me', win: true };
    const refused = [
      [mac, ['/', '/Users', '/Users/me', '/Users/me/', '/Users/me/Library', '/Users/me/Library/Caches/x', '/System/x', '/Library/x', '/Applications', '/private/var/folders/x', '/usr/local/lib',
        '/opt/homebrew', '/Volumes', '/Users/me/.config/x', '/Users/me/code/.git', '/Users/me/code/a/node_modules/b', '/Users/me/code/../Library']],
      [linux, ['/', '/home', '/home/me', '/etc', '/usr/lib/x', '/var/www', '/root', '/proc/1', '/mnt', '/mnt/c', '/mnt/c/Windows', '/mnt/c/Users/me', '/mnt/c/Users/me/AppData/Local/x', '/home/me/.cache/x']],
      [windows, ['C:\\', 'C:\\Users', 'C:\\Users\\me', 'c:\\users\\ME', 'C:\\Users\\other', 'C:\\Windows\\Temp', 'C:\\Program Files\\x', 'C:\\ProgramData', 'C:\\Users\\me\\AppData\\Local\\Temp', 'D:\\$RECYCLE.BIN',
        'D:\\Program Files (x86)', '\\\\server\\share\\x', 'D:\\code\\.hidden\\x', 'D:\\System Volume Information']],
    ];
    const allowed = [
      [mac, ['/Users/me/code', '/Users/me/Desktop', '/Volumes/Work', '/Volumes/Work/code']],
      [linux, ['/home/me/code', '/mnt/data', '/mnt/c/code', '/mnt/c/Users/me/code', '/run/media/me/disk/code', '/srv/code']],
      [windows, ['D:\\', 'D:\\code', 'C:\\code', 'C:\\Users\\me\\source\\repos', 'E:\\my projects']],
    ];
    for (const [who, list] of refused) for (const folder of list) assert.ok(whyNotSearch(folder, who), `${folder} must be refused`);
    for (const [who, list] of allowed) for (const folder of list) assert.equal(whyNotSearch(folder, who), '', folder);
  });

  test('S12: refused through the tool too, also with a link that points there', async () => {
    const junk = createJunk();
    const link = path.join(base, 'innocent');
    linkFolder(os.homedir(), link);
    for (const folder of ['', '   ', 'relative/path', '~', os.homedir(), path.parse(os.homedir()).root, link, path.join(base, 'does-not-exist'), 'x\0y', TOOL]) {
      const answer = await junk.scan(folder);
      assert.equal(answer.status, 400, `${JSON.stringify(folder)} must be refused`);
      assert.ok(answer.error);
    }
  });

  test('running programs: working folder, path in the command, and Windows without folders', () => {
    const snap = (cmd, cwds = {}) => fakeUnix([{ pid: 100, cmd }], { cwds });
    const used = '/Users/me/code/old-site';
    assert.equal(whoUses(used, snap('vim', { 100: `${used}/src` })), 'vim');
    assert.equal(whoUses(used, snap('vim', { 100: `${used}-2` })), '');
    assert.equal(whoUses(used, snap(`node ${used}/server.js`)), 'node');
    assert.equal(whoUses(used, snap(`code ${used}`)), 'code');
    assert.equal(whoUses(used, snap(`node ${used}-2/server.js`)), '');
    assert.equal(whoUses(used, snap('node', { 90: used, 80: used })), '', 'the tool itself and its shell do not count');
    const editor = (cmd) => fakeUnix([{ pid: 60, ppid: 1, cmd }, { pid: 70, ppid: 60, cmd: '-zsh' }], { cwds: {} });
    assert.equal(whoUses(used, editor(`/usr/bin/code ${used}`)), 'code', 'the editor this terminal is in does count');
    assert.equal(whoUses(used, editor(`npm exec kill-9mm --junk ${used}`)), '');
    const windows = 'D:\\code\\Old Site';
    assert.equal(whoUses(windows, fakeWindows([{ pid: 100, cmd: 'node "d:/code/old site/server.js"' }])), 'node');
    assert.equal(whoUses(windows, fakeWindows([{ pid: 100, cmd: 'node server.js' }]), (file) => file === `${windows}\\server.js`), 'node');
    assert.equal(whoUses(windows, fakeWindows([{ pid: 100, cmd: 'node server.js' }]), () => false), '');
  });

  test('workspace patterns', () => {
    assert.ok(inWorkspace(['packages/*'], 'packages/a') && inWorkspace(['./apps/**'], 'apps/a/b') && inWorkspace(['web'], 'web') && inWorkspace(['a/**/b'], 'a/b'));
    assert.ok(!inWorkspace(['packages/*'], 'packages/a/b') && !inWorkspace(['packages/*', '!packages/a'], 'packages/a') && !inWorkspace(['packages/{a,b}'], 'packages/a'));
    assert.ok(!inWorkspace(['pack.ges/*'], 'packages/a') && !inWorkspace([], 'a') && !inWorkspace(['*', '!{a,b}'], 'a'));
  });

  test('--junk prints and deletes nothing, and says what is wrong', async () => {
    const { root } = await buried();
    const before = picture(root);
    const good = spawnSync(process.execPath, [TOOL, '--junk', root], { encoding: 'utf8' });
    assert.equal(good.status, 0, good.stderr);
    assert.match(good.stdout, /2 MB +90 days +old-site\/node_modules/);
    assert.match(good.stdout, /Nothing was deleted\.\n$/);
    assert.deepEqual(picture(root), before);
    for (const args of [['--junk'], ['--junk', '--list'], ['--junk', os.homedir()], ['--junk', path.join(base, 'nope')]]) {
      const bad = spawnSync(process.execPath, [TOOL, ...args], { encoding: 'utf8' });
      assert.equal(bad.status, 1, args.join(' '));
      assert.ok(bad.stderr.trim() && !/\n +at /.test(bad.stderr));
    }
  });
});

describe('bury, undo, empty', () => {
  test('bury needs two clicks, undo gives back exactly the same files', async () => {
    const { root, project, target, key, junk } = await buried();
    const before = picture(root);
    const first = await junk.bury(key, false);
    assert.equal(first.result, 'confirm');
    assert.match(first.message, /^old-site\/node_modules, 2 MB, project not touched for 90 days\. Click again to bury it\. You can undo\.$/);
    assert.deepEqual(picture(root), before);

    const answer = await junk.bury(key, true);
    assert.equal(answer.result, 'buried', answer.message);
    assert.equal(answer.score.disk, 0, 'burying frees nothing yet');
    assert.equal(fs.existsSync(target), false);
    const status = await junk.junk();
    assert.deepEqual(status.items, []);
    assert.equal(status.graves[0].path, 'old-site/node_modules');

    assert.equal((await junk.unbury(status.graves[0].key)).result, 'unburied');
    assert.deepEqual(picture(root), before);
    assert.deepEqual(fs.readdirSync(root), ['old-site'], 'no empty graveyard stays behind');
    assert.ok(fs.existsSync(path.join(project, 'index.js')));

    const [again, ...others] = (await junk.junk()).items;
    assert.deepEqual([again?.path, others.length], ['old-site/node_modules', 0], 'after undo it is in the list again');
    assert.equal((await junk.bury(again.key, true)).result, 'buried', 'and it can be buried again');
    fs.writeFileSync(path.join(project, 'index.js'), '2');
    assert.equal((await junk.unbury((await junk.junk()).graves[0].key)).result, 'unburied');
    assert.deepEqual((await junk.junk()).items, [], 'but not when somebody works on the project now');
  });

  test('links to important files survive: at the top, deep inside, and as a loop', async () => {
    const important = newRoot('important');
    write(important, { 'thesis.txt': 'five years of work', 'photos/kid.jpg': BIG });
    const before = picture(important);
    const { root, project, target } = await buried();
    linkFolder(important, path.join(target, 'important'));
    linkFolder(path.join(important, 'photos'), path.join(target, 'left-pad', 'photos'));
    linkFolder(project, path.join(target, 'left-pad', 'loop'));
    if (!win) fs.symlinkSync(path.join(important, 'thesis.txt'), path.join(target, 'left-pad', 'thesis.txt'));
    const { junk, items } = await scan(root);
    assert.ok(items[0].size < BIG.length * 1.2, 'what a link points to is not counted');
    assert.equal((await junk.bury(items[0].key, true)).result, 'buried');
    assert.deepEqual(picture(important), before);

    const first = await junk.empty(false);
    assert.deepEqual([first.result, first.message], ['confirm', 'This deletes everything listed here for good. There is no undo after this. Click again to do it.']);
    assert.ok(fs.existsSync(path.join(root, GRAVEYARD)));
    const answer = await junk.empty(true);
    assert.equal(answer.result, 'emptied', answer.message);
    assert.ok(answer.freed >= BIG.length && answer.freed < BIG.length * 1.2);
    assert.equal(answer.score.disk, answer.freed);
    assert.deepEqual(picture(important), before, 'every important file has the same content');
    assert.deepEqual(fs.readdirSync(root), ['old-site']);
    assert.deepEqual(fs.readdirSync(project).sort(), ['index.js', 'package-lock.json', 'package.json']);
  });

  test('S10: anything that changed after the scan is refused', async () => {
    const changes = {
      'a file changed': ({ project }) => fs.writeFileSync(path.join(project, 'index.js'), '2'),
      'a new file': ({ project }) => fs.writeFileSync(path.join(project, 'new.js'), '2'),
      'the lockfile is gone': ({ project }) => fs.unlinkSync(path.join(project, 'package-lock.json')),
      'a note was put inside': ({ target }) => { fs.writeFileSync(path.join(target, 'note.txt'), 'x'); fs.utimesSync(path.join(target, 'note.txt'), 1, 1); },
      'it is a link now': ({ target, root }) => { fs.renameSync(target, path.join(root, 'moved')); linkFolder(path.join(root, 'moved'), target); },
      'the project is a link now': ({ project, root }) => { fs.renameSync(project, path.join(root, 'moved')); linkFolder(path.join(root, 'moved'), project); },
      'it is another folder now': ({ target, root }) => { fs.renameSync(target, path.join(root, 'moved')); fs.cpSync(path.join(root, 'moved'), target, { recursive: true, preserveTimestamps: true }); },
      'it is gone': ({ target, root }) => fs.renameSync(target, path.join(root, 'moved')),
    };
    for (const [what, change] of Object.entries(changes)) {
      const made = await buried();
      change(made);
      const before = picture(made.root);
      const answer = await made.junk.bury(made.key, true);
      assert.equal(answer.result, 'left', what);
      assert.match(answer.message, /^old-site\/node_modules was left alone\. ./, what);
      assert.deepEqual(picture(made.root), before, what);
      assert.equal(fs.existsSync(path.join(made.root, GRAVEYARD)), false, what);
    }
  });

  test('a program that starts after the scan is refused', async () => {
    // Windows does not tell where "node x.mjs" was started, so a name that another test uses would count as running here.
    const made = await buried({ 'late-server.mjs': 'setTimeout(() => process.exit(), 120000); console.log("up");' });
    const child = spawn(process.execPath, ['late-server.mjs'], { cwd: made.project, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
    cleanUp.push(() => stop(child.pid));
    await new Promise((done) => child.stdout.once('data', done));
    const answer = await made.junk.bury(made.key, true);
    assert.match(answer.message, /node is running in this project/);
    assert.ok(fs.existsSync(made.target));
    stop(child.pid);
  });

  test('unknown keys are refused', async () => {
    const { junk, target } = await buried();
    for (const key of ['f'.repeat(16), '', '__proto__', undefined]) {
      assert.equal((await junk.bury(key, true)).status, 404);
      assert.equal((await junk.unbury(key)).status, 404);
    }
    assert.ok(fs.existsSync(target));
  });

  test('undo refuses when there is a new node_modules, or the project is gone', async () => {
    const made = await buried();
    await made.junk.bury(made.key, true);
    const [{ key }] = (await made.junk.junk()).graves;
    fs.mkdirSync(made.target);
    assert.match((await made.junk.unbury(key)).message, /new node_modules/);
    fs.rmdirSync(made.target);
    fs.renameSync(made.project, path.join(made.root, 'renamed'));
    assert.match((await made.junk.unbury(key)).message, /gone or has moved/);
    linkFolder(path.join(made.root, 'renamed'), made.project);
    assert.match((await made.junk.unbury(key)).message, /gone or has moved/, 'a link in place of the project does not count');
    assert.equal(fs.existsSync(path.join(made.root, 'renamed', 'node_modules')), false);
    assert.equal((await made.junk.junk()).graves.length, 1, 'it is still safe in the graveyard');
  });

  test('the graveyard survives a restart, and a changed path cannot point outside', async () => {
    const made = await buried();
    const before = { ...picture(made.root) };
    await made.junk.bury(made.key, true);
    const yard = path.join(made.root, GRAVEYARD);
    const id = fs.readdirSync(yard).find((name) => /^[0-9a-f]{16}$/.test(name));
    const file = path.join(yard, id, 'info.json');
    const good = fs.readFileSync(file, 'utf8');
    const outside = newRoot('victim');
    write(outside, { 'package.json': '{}' });
    const paths = [`../${path.basename(outside)}/node_modules`, path.join(outside, 'node_modules'), 'old-site/../../x/node_modules', 'old-site/src', '.ssh/node_modules', '', 7, null, 'old-site\\..\\..\\node_modules', 'C:/x/node_modules'];
    for (const from of paths) {
      fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(good), from }));
      const { junk, graves } = await scan(made.root);
      assert.equal(graves.length, 1, String(from));
      const answer = await junk.unbury(graves[0].key);
      assert.equal(answer.result, 'left', String(from));
      // A path inside the scanned folder whose project is gone: that one can be emptied, but not put back.
      if (!win && from === 'C:/x/node_modules') { assert.equal(graves[0].canUndo, true); continue; }
      assert.equal(graves[0].canUndo, false);
      const emptied = await junk.empty(true);
      assert.deepEqual([emptied.result, emptied.freed], ['failed', 0], `not deleted either: ${from}`);
      assert.match(emptied.message, /look at it yourself/);
      assert.ok(fs.existsSync(path.join(yard, id, 'item', 'left-pad', 'big.js')));
    }
    assert.deepEqual(fs.readdirSync(outside), ['package.json']);
    fs.writeFileSync(file, good);
    const { junk, graves } = await scan(made.root);
    assert.equal((await junk.unbury(graves[0].key)).result, 'unburied');
    assert.deepEqual(picture(made.root), before);
  });

  test('a graveyard that is a link is never used', async () => {
    const elsewhere = newRoot('elsewhere');
    const inside = path.join(elsewhere, 'a'.repeat(16));
    write(inside, { 'info.json': { from: 'old-site/node_modules', size: 5 }, 'item/precious.txt': 'x' });
    const before = picture(elsewhere);
    const { root, target } = await buried();
    linkFolder(elsewhere, path.join(root, GRAVEYARD));
    const junk = createJunk();
    await junk.scan(root);
    await junk.finished();
    const { graves, items, warning } = await junk.junk();
    assert.deepEqual(graves, []);
    assert.match(warning, /not a normal folder/);
    assert.equal((await junk.bury(items[0].key, true)).result, 'left');
    assert.equal((await junk.empty(true)).result, 'nothing');
    assert.ok(fs.existsSync(target));
    assert.deepEqual(picture(elsewhere), before);
  });

  test('a graveyard item swapped for a link after the scan: only that is refused, nothing is followed', async () => {
    const important = newRoot('important');
    write(important, { 'thesis.txt': 'five years of work' });
    const made = await buried();
    await made.junk.bury(made.key, true);
    const yard = path.join(made.root, GRAVEYARD);
    const id = fs.readdirSync(yard).find((name) => /^[0-9a-f]{16}$/.test(name));
    fs.renameSync(path.join(yard, id, 'item'), path.join(made.root, 'aside'));
    linkFolder(important, path.join(yard, id, 'item'));
    const answer = await made.junk.empty(true);
    assert.equal(answer.result, 'failed');
    assert.deepEqual(picture(important), { 'thesis.txt': createHash('sha256').update('five years of work').digest('hex') });
  });

  test('only what was buried is deleted from the graveyard folder', async () => {
    const made = await buried();
    await made.junk.bury(made.key, true);
    write(path.join(made.root, GRAVEYARD), { 'my-file.txt': 'mine', 'b/c.txt': 'mine' });
    assert.equal((await made.junk.empty(true)).result, 'emptied');
    assert.ok(fs.existsSync(path.join(made.root, GRAVEYARD, 'my-file.txt')) && fs.existsSync(path.join(made.root, GRAVEYARD, 'b/c.txt')));
  });

  test('emptying that stops halfway: the rest stays, and cannot be put back by accident', { skip: win && 'needs Unix folder permissions' }, async () => {
    const made = await buried({ 'node_modules/zzz/package.json': '{}' });
    await made.junk.bury(made.key, true);
    const yard = path.join(made.root, GRAVEYARD);
    const id = fs.readdirSync(yard).find((name) => /^[0-9a-f]{16}$/.test(name));
    // A folder on the way that disappears from under the tool makes it stop.
    fs.mkdirSync(path.join(yard, id, 'item', 'left-pad', 'locked'));
    execFileSync('mkfifo', [path.join(yard, id, 'item', 'left-pad', 'locked', 'x')]);
    const real = fs.promises.unlink;
    fs.promises.unlink = async (file) => { if (file.endsWith(`locked${path.sep}x`)) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); return real(file); };
    let answer;
    try { answer = await made.junk.empty(true); } finally { fs.promises.unlink = real; }
    assert.equal(answer.result, 'failed');
    const { graves } = await scan(made.root);
    assert.equal(graves.length, 1);
    assert.equal(graves[0].canUndo, false);
    const { junk } = await scan(made.root);
    assert.equal((await junk.empty(true)).result, 'emptied', 'trying again finishes it');
    assert.equal(fs.existsSync(yard), false);
  });

  test('folders without write permission can be emptied', { skip: win && 'needs Unix folder permissions' }, async () => {
    const made = await buried();
    fs.chmodSync(path.join(made.target, 'left-pad'), 0o555);
    await made.junk.bury(made.key, true);
    assert.equal((await made.junk.empty(true)).result, 'emptied');
  });

  test('S11: a wipe() that follows links is caught, and nothing is deleted', async () => {
    let source = fs.readFileSync(TOOL, 'utf8');
    const breakIt = (from, to) => {
      assert.equal(source.split(from).length, 2, `wipe() has changed, update this test: ${from}`);
      source = source.replace(from, to);
    };
    breakIt('const own = await realFolder(dir, dev);', 'const own = await fs.stat(dir);');
    breakIt(`const info = await fs.lstat(full);
        if (info.isDirectory() && !info.isSymbolicLink()) folders.push(full);`, `const info = await fs.stat(full);
        if (info.isDirectory()) folders.push(full);`);
    const file = path.join(base, 'broken.mjs');
    fs.writeFileSync(file, source);
    const broken = await import(pathToFileURL(file));

    const important = newRoot('important');
    write(important, { 'thesis.txt': 'five years of work' });
    const old = fs.readdirSync(os.tmpdir());
    const run = async (options) => {
      const { root, target } = await buried();
      linkFolder(important, path.join(target, 'important'));
      const junk = broken.createJunk(options);
      await junk.scan(root);
      await junk.finished();
      await junk.bury((await junk.junk()).items[0].key, true);
      return { answer: await junk.empty(true), graves: (await junk.junk()).graves };
    };
    const { answer, graves } = await run();
    assert.deepEqual([answer.result, answer.message], ['failed', 'The safety test for links failed on this computer, so nothing was deleted.']);
    assert.equal(graves.length, 1);
    assert.ok(fs.existsSync(path.join(important, 'thesis.txt')));
    // The same broken copy without the safety test does destroy the file. So the test above means something.
    await run({ prove: async () => true });
    assert.equal(fs.existsSync(path.join(important, 'thesis.txt')), false);
    for (const name of fs.readdirSync(os.tmpdir())) {
      if (name.startsWith('kill-9mm-test-') && !old.includes(name)) fs.rmSync(path.join(os.tmpdir(), name), { recursive: true, force: true });
    }
  });

  test('two steps at once are refused', async () => {
    const made = await buried();
    const [a, b] = await Promise.all([made.junk.bury(made.key, true), made.junk.bury(made.key, true)]);
    assert.deepEqual([a.result, b.status], ['buried', 409]);
  });
});
