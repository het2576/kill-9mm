#!/usr/bin/env node
// kill -9mm: find forgotten dev servers and old project junk, and shoot them.
//
// One file, no dependencies, no network calls. It only talks to your own browser on 127.0.0.1.
//
//   1. Rules          what counts as a dev server, and what is never touched
//   2. Reading        ps + lsof on macOS and Linux, one PowerShell call on Windows
//   3. Servers        turning processes into a list with a name and a state
//   4. Killing        and bringing back
//   5. Junk           judge() decides, bury and undo only rename, wipe() is the only delete
//   6. Caches         npm, pip and Docker, with their own commands. And the biggest apps
//   7. Demo           fake servers and fake junk
//   8. Local server   the page and its API routes
//   9. Page           HTML, CSS and the game
//  10. Command line

import { execFile, spawn } from 'node:child_process';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, readlinkSync, realpathSync } from 'node:fs';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const VERSION = '0.1.1';
const HOUR = 3600;
const DAY = 24 * HOUR;
const MB = 1024 * 1024;
const sizeText = (bytes) => (bytes < 1000 * MB ? `${Math.round(bytes / MB)} MB` : `${(bytes / MB / 1024).toFixed(1)} GB`);
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/** An error with a message that is meant for the person running the tool. */
class Problem extends Error {}

// ---------------------------------------------------------------------------------------------
// 1. Rules
// ---------------------------------------------------------------------------------------------

/** Only these programs can be a dev server. Everything else is ignored from the start. */
const RUNTIME = /^(node|nodejs|bun|deno|python[\d.]*w?|pypy[\d.]*|rubyw?[\d.]*|php[\d.]*|php-cgi)$/i;

/**
 * Never shown and never killed. This is matched against the program or script being run, never
 * against its parent folders, so a project in ~/code/my-claude-app still shows up.
 */
const NEVER_WORDS = [
  // databases, queues and stores
  'postgres\\w*', 'postmaster', 'pglite\\w*', 'pgbouncer', 'mysql\\w*', 'mariadb\\w*', 'mongo\\w*', 'redis\\w*',
  'valkey\\w*', 'memcached', 'sqlite\\w*', 'sqld', 'libsql', 'clickhouse\\w*', 'cockroach\\w*', 'cassandra',
  'elasticsearch', 'opensearch', 'meilisearch', 'typesense', 'neo4j', 'influx\\w*', 'surreal\\w*', 'couch\\w*',
  'arango\\w*', 'dynamo\\w*', 'dynalite', 'etcd', 'consul', 'zookeeper', 'kafka', 'rabbitmq\\w*', 'nats', 'minio',
  'qdrant', 'weaviate', 'milvus', 'chroma', 'chromadb', 'supabase', 'prisma',
  // containers
  'docker\\w*', 'containerd\\w*', 'podman', 'colima', 'orbstack', 'lima', 'limactl', 'buildkit\\w*', 'k3s', 'kubelet',
  'minikube', 'vpnkit',
  // AI tools and local models
  'ollama', 'lmstudio', 'llama\\w*', 'vllm', 'claude\\w*', 'codex\\w*', 'anthropic', 'copilot\\w*', 'opencode', 'aider',
  'hermes\\w*', '\\w*mcp\\w*',
  // editors, language servers, debuggers and notebooks
  'vscode\\w*', 'openvscode', 'code-server', 'codium', 'cursor\\w*', 'windsurf\\w*', 'antigravity\\w*', 'electron\\w*',
  'nvim', 'language[-_ ]?server\\w*', 'langserver', '\\w*lsp', 'tsserver\\w*', 'typingsinstaller',
  'eslint_d', 'eslintserver', 'pyright\\w*', 'jedi', 'solargraph', 'sorbet', 'intelephense', 'volar', 'debugpy',
  'ipykernel\\w*', 'jupyter\\w*',
  // keeps other programs running, and other copies of this tool
  'supervisord', 'kill-9mm',
];
const NEVER = new RegExp(`(^|[^a-z0-9])(${NEVER_WORDS.join('|')})([^a-z0-9]|$)`, 'i');

/** Editors have short names, so these only count when they are the whole program name. */
const EDITOR_PROGRAM = /^(code|code - insiders|zed|vim|emacs|subl|sublime_text)$/i;

/** Tools that start the real server as a child, and would start it again if only the child died. */
const WATCHER = /^(nodemon|tsx|ts-node-dev|node-dev|next|nuxt|nuxi|react-scripts|cross-env|cross-env-shell|dotenv|dotenv-cli|env-cmd|concurrently|turbo)$/i;

/** Tools that keep servers running on purpose. */
const SUPERVISOR = /^(pm2|supervisord|forever|circusd)$/i;

const isNever = (names) => names.some((name) => name && (NEVER.test(name) || EDITOR_PROGRAM.test(name)));

/** Scripts that belong to the system, to an installed app or to an editor extension. */
function isInstalledSoftware(file, home, win) {
  if (!file) return false;
  if (win) {
    const f = file.replaceAll('/', '\\');
    if (/\\(\.vscode|\.vscode-insiders|\.vscode-server|\.cursor|\.windsurf|\.antigravity)\\/i.test(f)) return true;
    if (home && startsWithFolder(f, `${home}\\.claude`, true)) return true;
    if (/\\node_modules\\/i.test(f) && !/\\resources\\app\\/i.test(f)) return false;
    return /^[a-z]:\\(windows|programdata|program files( \(x86\))?)\\/i.test(f) || /\\resources\\app\\/i.test(f);
  }
  if (/^\/Applications\/.*\.app\//.test(file) && !/\/Python\.app\//.test(file)) return true;
  if (home) {
    const own = ['.vscode', '.vscode-insiders', '.vscode-server', '.cursor', '.cursor-server', '.windsurf',
      '.antigravity', '.claude', '.codex', '.hermes'];
    if (own.some((folder) => file.startsWith(`${home}/${folder}/`))) return true;
  }
  if (/\/node_modules\//.test(file)) return false;
  if (/^\/(usr\/)?s?bin\/(flask|uvicorn|gunicorn|hypercorn|django-admin|rails|puma|rackup)$/.test(file)) return false;
  return /^\/(System|usr\/bin|usr\/sbin|usr\/lib|usr\/libexec|usr\/share|bin|sbin)\//.test(file);
}

function startsWithFolder(file, folder, win) {
  const [a, b] = win ? [file.toLowerCase(), folder.toLowerCase()] : [file, folder];
  return a.startsWith(b + (win ? '\\' : '/'));
}

/** Last part of a path, without .exe. */
function baseName(file, win) {
  return (win ? path.win32 : path.posix).basename(file ?? '').replace(/\.exe$/i, '').replace(/^-/, '');
}

const SCRIPT_FILE = /\.([cm]?[jt]sx?|py|rb|ru|php)$/i;
const FLAG_WITH_VALUE = {
  node: /^(-r|--require|--import|--loader|--experimental-loader|-C|--conditions|--env-file|--watch-path|--title|--inspect-port)$/,
  bun: /^(-r|--preload|--cwd|-c|--config|--env-file)$/,
  deno: /^(-c|--config|--import-map|--env-file|--port|--host)$/,
  python: /^(-W|-X)$/,
  ruby: /^(-I|-r|-C)$/,
  php: /^(-S|-t|-d|-c)$/,
};

/** Works out what a process is really running: its runtime, its script, and the names to check. */
function identify(p, win) {
  const first = baseName(p.argv[0], win);
  const info = { runtime: RUNTIME.test(p.name) ? p.name.toLowerCase() : '', script: '', module: '', rest: [] };
  info.names = [p.name, first];
  // Some servers rename themselves, for example "next-server (v15.1.0)". Then there is no script to read.
  if (!info.runtime || !RUNTIME.test(first)) return info;

  const family = /^(node|bun|deno|python|pypy|ruby|php)/i.exec(info.runtime)[0].replace('pypy', 'python');
  let subcommand = family === 'bun' || family === 'deno';
  for (let i = 1; i < p.argv.length; i++) {
    const arg = p.argv[i];
    if (arg.startsWith('-') && arg.length > 1) {
      if (family === 'python' && /^-[a-zA-Z]*m$/.test(arg)) {
        info.module = p.argv[i + 1] ?? '';
        info.rest = p.argv.slice(i + 2);
        break;
      }
      if (/^(-e|-p|--eval|--print)$/.test(arg) || (family === 'python' && arg === '-c')) break;
      if (FLAG_WITH_VALUE[family].test(arg)) i++;
      continue;
    }
    if (subcommand && /^(run|serve|x|exec|start|task|test)$/.test(arg)) {
      subcommand = false;
      continue;
    }
    info.script = arg;
    info.rest = p.argv.slice(i + 1);
    break;
  }

  if (info.script) {
    const parts = info.script.split(/[\\/]+/);
    parts.forEach((part, i) => {
      if (part !== 'node_modules') return;
      const next = parts[i + 1] ?? '';
      info.names.push(next === '.bin' || next.startsWith('@') ? `${next}/${parts[i + 2] ?? ''}` : next);
    });
    info.names.push(parts.at(-1).replace(SCRIPT_FILE, ''));
  }
  if (info.module) info.names.push(info.module);
  // "uvicorn mcp_server:app" runs mcp_server, so check that name too.
  const tool = info.module || baseName(info.script, win);
  if (/^(uvicorn|gunicorn|hypercorn|flask)$/i.test(tool)) {
    info.names.push(info.rest.find((arg) => !arg.startsWith('-') && arg !== 'run') ?? '');
  }
  return info;
}

/** If the process is npm, pnpm, yarn or bun running something, says which one and with what. */
function packageManager(p, win) {
  const first = baseName(p.argv[0], win).toLowerCase();
  let pm = first;
  let args = p.argv.slice(1);
  if (!/^(npm|npx|pnpm|pnpx|yarn|yarnpkg|bun|bunx)$/.test(first)) {
    const id = identify(p, win);
    if (!id.script) return null;
    pm = baseName(id.script, win).toLowerCase().replace(SCRIPT_FILE, '');
    if (/^(npm|npx)-cli$/.test(pm)) pm = pm.slice(0, 3);
    if (/^yarn(pkg|-[\d.a-z-]+)$/.test(pm)) pm = 'yarn';
    if (!/^(npm|npx|pnpm|pnpx|yarn)$/.test(pm)) return null;
    args = id.rest;
  }
  if (pm === 'yarnpkg') pm = 'yarn';
  if (pm === 'bun') {
    // "bun server.ts" is a server. "bun run dev" and "bun dev" are wrappers.
    const target = args.filter((arg) => !arg.startsWith('-') && !/^(run|x)$/.test(arg))[0];
    if (!target || SCRIPT_FILE.test(target) || /[\\/]/.test(target)) return null;
  }
  return { pm, args };
}

/** The package.json script a package manager is running, or null. */
function packageScript({ pm, args }) {
  const extra = [...args];
  // These choose a folder or change the output. We already know the folder.
  for (let i = 0; i < extra.length; i++) {
    if (/^(-w|--workspace|--prefix|--filter|-F|-C|--dir|--cwd)$/.test(extra[i])) extra.splice(i--, 2);
    else if (/^(--workspace|--prefix|--filter|--dir|--cwd)=|^(-s|--silent)$/.test(extra[i])) extra.splice(i--, 1);
  }
  let script = extra.shift();
  if (/^(run|run-script)$/.test(script ?? '')) script = extra.shift();
  else if (pm === 'npm' && !/^(start|test|stop|restart)$/.test(script ?? '')) return null;
  else if (!/^(pnpm|yarn|bun|npm)$/.test(pm) || /^(exec|dlx|x|create|add|install|i)$/.test(script ?? '')) return null;
  if (!script || !/^[\w:.@/-]+$/.test(script) || script.startsWith('-')) return null;
  if (extra[0] === '--') extra.shift();
  return { pm, script, extra };
}

/** "sh -c ..." or "cmd /c ...", which npm puts between itself and the script. */
function isCommandShell(p, win) {
  if (win) return /^cmd$/i.test(p.name) && p.argv.some((arg) => /^\/c$/i.test(arg));
  return /^(sh|bash|dash|zsh|ash)$/.test(baseName(p.argv[0])) && /^-[a-z]*c$/.test(p.argv[1] ?? '');
}

// ---------------------------------------------------------------------------------------------
// 2. Reading the system
//
// The parsers take text and return data, so they can be tested on any machine.
// ---------------------------------------------------------------------------------------------

/** Rejects when the command is missing, blocked or stuck. A normal exit code above 0 is not an error here. */
/**
 * npx and npm put the node_modules/.bin folders of a project first in PATH. A package there could bring its own
 * "git" or "docker", so those folders are skipped, and relative ones too.
 */
export const safePath = (text = '', win = process.platform === 'win32') => text.split(win ? ';' : ':').map((dir) => dir.replace(/^"|"$/g, ''))
  .filter((dir) => (win ? path.win32 : path.posix).isAbsolute(dir) && !/[\\/]node_modules([\\/]|$)/i.test(dir));

function run(command, args, { timeout = 15000, env = process.env, cwd } = {}) {
  return new Promise((resolve, reject) => {
    // On Windows every program is started by its full path, so PATH does not matter there.
    const clean = process.platform === 'win32' ? env : { ...env, PATH: safePath(env.PATH).join(':') };
    const options = { timeout, maxBuffer: 64 * 1024 * 1024, windowsHide: true, env: clean, cwd };
    execFile(command, args, options, (error, stdout, stderr) => {
      if (error?.syscall?.startsWith('spawn')) reject(error);
      else if (error?.killed) reject(new Problem(`Looking for servers took too long, because "${path.basename(command)}" did not answer. Try again.`));
      else resolve({ stdout, stderr, code: error ? (error.code ?? 1) : 0 });
    });
  });
}

/** Turns "command not found" into a sentence that helps, and leaves other problems as they are. */
const explain = (message) => (error) => {
  throw error instanceof Problem ? error : new Problem(message);
};

/** English dates, but real UTF-8 folder names. */
function plainEnv() {
  const env = { ...process.env, LC_TIME: 'C', LC_CTYPE: process.platform === 'darwin' ? 'UTF-8' : 'C.UTF-8' };
  delete env.LC_ALL;
  return env;
}

const PS_ARGS = ['-axwwo', 'pid=,ppid=,pgid=,uid=,rss=,stat=,lstart=,command='];
const PS_LINE = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\w{3}\s+\w{3}\s+\d+\s+[\d:]+\s+\d{4})\s+(.*)$/;

export function parsePs(text, uid) {
  const procs = new Map();
  for (const line of text.split('\n')) {
    const m = PS_LINE.exec(line);
    if (!m || m[6].startsWith('Z')) continue; // Z: already dead, waiting to be cleaned up
    const argv = splitPsCommand(m[8]);
    procs.set(Number(m[1]), {
      pid: Number(m[1]), ppid: Number(m[2]), pgid: Number(m[3]), mine: Number(m[4]) === uid,
      ram: Number(m[5]) * 1024, start: Date.parse(m[7]), startId: m[7], cmd: m[8].trim(), argv,
      name: baseName(argv[0]),
    });
  }
  return procs;
}

/** ps prints arguments without quotes, so a script path with spaces has to be put back together. */
function splitPsCommand(command) {
  const words = command.trim().split(/\s+/);
  const out = [words[0]];
  for (let i = 1; i < words.length; i++) {
    let word = words[i];
    const complete = SCRIPT_FILE.test(word) || /\/\.?bin\/[^/]+$/.test(word); // "/app/node_modules/.bin/nodemon server.js"
    if (/^(\/|\.\.?\/)/.test(word) && !complete) {
      let joined = word;
      for (let j = i + 1; j < words.length && !words[j].startsWith('-'); j++) {
        joined += ` ${words[j]}`;
        if (SCRIPT_FILE.test(words[j]) || /\/node_modules\/\.bin\/\S+$/.test(joined)) {
          word = joined;
          i = j;
          break;
        }
      }
    }
    out.push(word);
  }
  return out;
}

const portOf = (address) => Number(/:(\d+)$/.exec(address)?.[1] ?? 0);

/** Output of: lsof -nP -iTCP -sTCP:LISTEN,ESTABLISHED -FpcnT */
export function parseLsof(text) {
  const listeners = [];
  const busy = new Set();
  let pid = 0;
  let program = '';
  let name = '';
  for (const line of text.split('\n')) {
    const value = line.slice(1);
    if (line[0] === 'p') pid = Number(value);
    else if (line[0] === 'c') program = value;
    else if (line[0] === 'n') name = value;
    else if (line[0] === 'T' && value.startsWith('ST=')) {
      const port = portOf(name.split('->')[0]);
      if (value === 'ST=LISTEN') listeners.push({ pid, port, program });
      else if (value === 'ST=ESTABLISHED') busy.add(port);
    }
  }
  return { listeners, busy };
}

/** Output of: ss -Htnap */
export function parseSs(text) {
  const listeners = [];
  const busy = new Set();
  for (const line of text.split('\n')) {
    const [state, , , local] = line.trim().split(/\s+/);
    if (!local) continue;
    if (state === 'ESTAB') busy.add(portOf(local));
    if (state !== 'LISTEN') continue;
    const pids = [...line.matchAll(/pid=(\d+)/g)].map((m) => Number(m[1]));
    for (const pid of pids.length ? new Set(pids) : [0]) listeners.push({ pid, port: portOf(local) });
  }
  return { listeners, busy };
}

/**
 * Process IDs of real background services in "launchctl list".
 * Normal apps are in that list too, as "application.<name>". Those are skipped, because otherwise
 * everything started from Terminal or an editor would look like a service.
 */
export function parseLaunchctl(text) {
  const pids = new Set();
  for (const line of text.split('\n')) {
    const [pid, , label] = line.split('\t');
    if (/^\d+$/.test(pid) && label && !label.startsWith('application.')) pids.add(Number(pid));
  }
  return pids;
}

/**
 * True if /proc/<pid>/cgroup belongs to a systemd service. Only the last unit in the path counts:
 * terminals live under user@1000.service too, but in their own .scope or app-*.service.
 */
export function isServiceCgroup(text) {
  const lines = text.split('\n');
  const line = lines.find((l) => l.startsWith('0::') && l.length > 4) ?? lines.find((l) => l.includes(':name=systemd:'));
  const unit = (line ?? '').split('/').filter((part) => /\.(service|scope)$/.test(part)).at(-1) ?? '';
  if (!unit.endsWith('.service') || /^user@\d+\.service$/.test(unit)) return false;
  return !/^app-.*\.service$/.test(unit) || unit.endsWith('@autostart.service');
}

/** Splits a Windows command line the same way Windows does. */
export function splitWindowsArgs(line) {
  const args = [];
  let arg = '';
  let quoted = false;
  let started = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === '\\') {
      let count = 1;
      while (line[i + 1] === '\\') { count++; i++; }
      if (line[i + 1] === '"') {
        arg += '\\'.repeat(Math.floor(count / 2));
        if (count % 2) { arg += '"'; i++; }
      } else arg += '\\'.repeat(count);
      started = true;
    } else if (c === '"') {
      quoted = !quoted;
      started = true;
    } else if (!quoted && (c === ' ' || c === '\t')) {
      if (started) args.push(arg);
      arg = '';
      started = false;
    } else {
      arg += c;
      started = true;
    }
  }
  if (started) args.push(arg);
  return args;
}

// One call per scan. Only single quotes in here, so it survives being passed as an argument.
// The owner is only looked up for programs we might show or climb to, because it is slow.
export const WINDOWS_SCRIPT = `
$ErrorActionPreference='Stop';
$ProgressPreference='SilentlyContinue';
try{[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false}catch{};
$all=@(Get-CimInstance -ClassName Win32_Process);
$self=$all|Where-Object{$_.ProcessId -eq $PID}|Select-Object -First 1;
$me=(Invoke-CimMethod -InputObject $self -MethodName GetOwnerSid).Sid;
$procs=@($all|ForEach-Object{
$mine=$null;
if($_.Name -match '^(node|bun|bunx|deno|python[0-9.]*w?|pypy[0-9.]*|rubyw?|php|php-cgi|cmd|pnpm|yarn)[.]exe$'){
$mine=$false;
try{$sid=(Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid;$mine=[bool]($sid -and ($sid -eq $me))}catch{}
};
$ticks='0';if($_.CreationDate){$ticks=[string]$_.CreationDate.ToUniversalTime().Ticks};
[pscustomobject]@{id=$_.ProcessId;pp=$_.ParentProcessId;n=$_.Name;x=$_.ExecutablePath;c=$_.CommandLine;m=$_.WorkingSetSize;t=$ticks;s=$_.SessionId;o=$mine}
});
$tcp=@(Get-NetTCPConnection -State Listen,Established -ErrorAction SilentlyContinue|ForEach-Object{[pscustomobject]@{p=$_.OwningProcess;l=$_.LocalPort;s=[string]$_.State}});
$services=@(Get-CimInstance -ClassName Win32_Service -Filter 'ProcessId>0'|ForEach-Object{$_.ProcessId});
ConvertTo-Json -Compress -Depth 4 -InputObject @{procs=$procs;tcp=$tcp;services=$services}
`.trim().replace(/\n/g, ' ');

/** PowerShell gives an object instead of a list when there is one result, and sometimes {value: []}. */
function toList(value) {
  if (Array.isArray(value)) return value;
  if (value === null || value === undefined || value === '') return [];
  return Array.isArray(value.value) ? value.value : [value];
}

export function parseWindows(text) {
  const clean = String(text ?? '').replace(/^\uFEFF/, '').replace(/[\u0000-\u001f]+/g, ' ').trim();
  if (!clean) throw new Problem('PowerShell gave no answer, so there is nothing to show. Try again in a new terminal.');
  let data;
  try {
    data = JSON.parse(clean);
  } catch {
    throw new Problem('PowerShell gave an answer that could not be read. Try again in a new terminal.');
  }
  const procs = new Map();
  for (const row of toList(data.procs)) {
    const pid = Number(row?.id);
    if (!pid) continue;
    const cmd = String(row.c || row.x || row.n || '');
    const ticks = /^\d+$/.test(row.t ?? '') ? BigInt(row.t) : 0n;
    procs.set(pid, {
      pid, ppid: Number(row.pp) || 0, pgid: 0, mine: typeof row.o === 'boolean' ? row.o : undefined,
      ram: Number(row.m) || 0, start: ticks ? Number((ticks - 621355968000000000n) / 10000n) : 0,
      startId: String(row.t), cmd, argv: splitWindowsArgs(cmd), name: baseName(String(row.n || ''), true),
      session: Number(row.s), exe: String(row.x || ''),
    });
  }
  const listeners = [];
  const busy = new Set();
  for (const row of toList(data.tcp)) {
    if (/^(listen|2)$/i.test(row?.s)) listeners.push({ pid: Number(row.p), port: Number(row.l) });
    else if (/^(established|5)$/i.test(row?.s)) busy.add(Number(row.l));
  }
  return { procs, listeners, busy, services: new Set(toList(data.services).map(Number)) };
}

async function readWindows() {
  const shell = path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  const blocked = 'kill -9mm needs PowerShell to look for servers, and PowerShell is blocked or missing on this computer.';
  const args = ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', WINDOWS_SCRIPT];
  const result = await run(shell, args, { timeout: 45000 }).catch(explain(blocked));
  if (result.code !== 0 && !result.stdout.trim()) throw new Problem(blocked);
  return parseWindows(result.stdout);
}

async function readUnix() {
  const linux = process.platform === 'linux';
  const env = plainEnv();
  const services = linux ? Promise.resolve(null) : run('launchctl', ['list'], { env }).catch(() => null);
  const [ps, sockets] = await Promise.all([
    run('ps', PS_ARGS, { env }).catch(explain('kill -9mm needs the "ps" command. On Debian or Ubuntu, run: sudo apt install procps')),
    run('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN,ESTABLISHED', '-FpcnT'], { env }).then(
      (r) => parseLsof(r.stdout),
      async (error) => {
        if (!linux) return explain('kill -9mm needs the "lsof" command, and it is missing on this computer.')(error);
        const ss = await run('ss', ['-Htnap'], { env })
          .catch(explain('kill -9mm needs "lsof" or "ss". On Debian or Ubuntu, run: sudo apt install lsof'));
        return parseSs(ss.stdout);
      },
    ),
  ]);
  const procs = parsePs(ps.stdout, process.getuid());
  if (!procs.size) throw new Problem('The "ps" command on this computer is too limited. On Alpine Linux, run: apk add procps');
  const snap = { procs, ...sockets, services: new Set() };
  if (linux) addLinuxDetails(snap);
  else {
    snap.services = parseLaunchctl((await services)?.stdout ?? '');
    // ps shows the new title when a server renames itself. lsof still knows the real program.
    for (const { pid, program } of snap.listeners) {
      const p = procs.get(pid);
      if (p && RUNTIME.test(program ?? '')) p.name = program;
    }
  }
  return snap;
}

/** Linux has exact answers in /proc, so use those instead of guessing from the ps text. */
function addLinuxDetails(snap) {
  const read = (pid, file) => {
    try { return readFileSync(`/proc/${pid}/${file}`, 'utf8'); } catch { return ''; }
  };
  for (const p of snap.procs.values()) {
    if (!p.mine) continue;
    try {
      p.exe = readlinkSync(`/proc/${p.pid}/exe`).replace(/ \(deleted\)$/, '');
      p.name = baseName(p.exe);
    } catch { /* keep the ps name */ }
    const argv = read(p.pid, 'cmdline').split('\0').filter(Boolean);
    if (argv.length === 1) p.argv = argv[0].trim().split(/\s+/);
    else if (argv.length) p.argv = argv;
    // Exact start time in clock ticks. The one from ps can jump by a second between two calls.
    const ticks = read(p.pid, 'stat').split(') ').at(-1).split(' ')[19];
    if (ticks) p.startId = ticks;
    if (isServiceCgroup(read(p.pid, 'cgroup'))) snap.services.add(p.pid);
  }
}

async function readCwds(pids) {
  const cwds = new Map();
  if (!pids.length || process.platform === 'win32') return cwds;
  if (process.platform === 'linux') {
    for (const pid of pids) {
      try { cwds.set(pid, readlinkSync(`/proc/${pid}/cwd`).replace(/ \(deleted\)$/, '')); } catch { /* it is gone */ }
    }
    return cwds;
  }
  const { stdout } = await run('lsof', ['-a', '-d', 'cwd', '-Fpn', '-p', pids.join(',')], { env: plainEnv() });
  let pid = 0;
  for (const line of stdout.split('\n')) {
    if (line[0] === 'p') pid = Number(line.slice(1));
    else if (line[0] === 'n') cwds.set(pid, line.slice(1));
  }
  return cwds;
}

// ---------------------------------------------------------------------------------------------
// 3. Servers
// ---------------------------------------------------------------------------------------------

function parentOf(snap, p) {
  const parent = snap.procs.get(p.ppid);
  if (!parent || parent.pid === p.pid) return null;
  // Windows keeps the old parent ID forever. If that ID started later, it is a different process.
  if (snap.win && parent.start > p.start) return null;
  return parent;
}

function ancestorsOf(snap, p) {
  const list = [];
  for (let up = parentOf(snap, p); up && !list.includes(up); up = parentOf(snap, up)) list.push(up);
  return list;
}

function mapChildren(snap) {
  const children = new Map();
  for (const p of snap.procs.values()) {
    if (snap.win && /^conhost$/i.test(p.name)) continue; // the console window, not a real child
    const parent = parentOf(snap, p);
    if (!parent) continue;
    if (!children.has(parent.pid)) children.set(parent.pid, []);
    children.get(parent.pid).push(p);
  }
  return children;
}

/** From the server up to its npm, pnpm, yarn or bun wrapper, only while there is a single child. */
function climb(snap, p) {
  const chain = [p];
  const canTake = (up) => up && up.mine && !snap.protected.has(up.pid) && snap.children.get(up.pid)?.length === 1;
  const isWrapper = (up) => packageManager(up, snap.win) !== null;
  for (;;) {
    const top = chain.at(-1);
    const parent = parentOf(snap, top);
    if (!canTake(parent)) return chain;
    if (isWrapper(parent) || isWatcher(parent, top, snap.win)) {
      chain.push(parent);
      continue;
    }
    const above = isCommandShell(parent, snap.win) ? parentOf(snap, parent) : null;
    if (!canTake(above) || !(isWrapper(above) || isWatcher(above, parent, snap.win))) return chain;
    chain.push(parent, above);
  }
}

function isWatcher(parent, child, win) {
  const id = identify(parent, win);
  if (!id.runtime) return false;
  if (id.names.some((name) => WATCHER.test(name.replace(/^\.bin\//, '')))) return true;
  if (parent.argv.some((arg) => /^--(watch|hot)$/.test(arg)) && /^(node|bun|deno)/.test(id.runtime)) return true;
  // Django and Flask restart themselves by running the same command again as a child.
  return /^python/.test(id.runtime) && parent.argv.slice(1).join(' ') === child.argv.slice(1).join(' ');
}

/** MCP servers and editor helpers are started directly by the editor or AI tool, with no terminal between. */
function isHelperOfHiddenProgram(snap, chain) {
  let p = chain.at(-1);
  let hasScript = false;
  for (const link of chain) {
    const pm = packageManager(link, snap.win);
    if (!pm) continue;
    if (packageScript(pm)) hasScript = true;
    else if (isNever([pm.args.find((arg) => !/^(-.*|exec|x|dlx)$/.test(arg)) ?? ''])) return true;
  }
  // The wrapper can have other children, so keep looking past it.
  let parent = parentOf(snap, p);
  while (parent && packageManager(parent, snap.win) && !packageScript(packageManager(parent, snap.win))) {
    const { args } = packageManager(parent, snap.win);
    if (isNever([args.find((arg) => !/^(-.*|exec|x|dlx)$/.test(arg)) ?? ''])) return true;
    p = parent;
    parent = parentOf(snap, p);
  }
  if (!parent || isInit(snap, parent) || SUPERVISOR.test(parent.name)) return false;
  const app = /^\/Applications\/(?:.*\/)?([^/]+)\.app\//.exec(parent.cmd)?.[1];
  const { names } = identify(parent, snap.win);
  if (names.includes('kill-9mm')) return false; // a server that was brought back
  if (isNever([...names, app ?? ''])) return true;
  return Boolean(app) && !hasScript;
}

/** Processes that look like a dev server and are allowed to be shown. */
export function findCandidates(snap) {
  const seen = new Set();
  return snap.listeners.map(({ pid }) => snap.procs.get(pid)).filter((p) => {
    if (!p || seen.has(p.pid)) return false;
    seen.add(p.pid);
    if (p.mine !== true || snap.protected.has(p.pid)) return false;
    const id = identify(p, snap.win);
    if (!id.runtime || isNever(id.names)) return false;
    const absolute = (snap.win ? path.win32 : path.posix).isAbsolute(id.script);
    if (absolute && isInstalledSoftware(id.script, snap.home, snap.win)) return false;
    if (!snap.win && isInstalledSoftware(p.cmd, '', false) && /^\/Applications\//.test(p.cmd)) return false;
    return !isHelperOfHiddenProgram(snap, climb(snap, p));
  });
}

/** Adds what the other steps need: parents to protect and a list of children. */
export function prepare(raw, { platform = process.platform, self = process.pid, home = os.homedir() } = {}) {
  const snap = { ...raw, win: platform === 'win32', home, cwds: raw.cwds ?? new Map() };
  snap.children = mapChildren(snap);
  const me = snap.procs.get(self);
  snap.protected = new Set([self, ...(me ? ancestorsOf(snap, me).map((p) => p.pid) : [])]);
  return snap;
}

/** Everything that has to go for this server to be gone, without anything on the never list. */
function findVictims(snap, root) {
  const victims = new Map();
  let clean = true;
  const allowed = (p) => {
    const ok = p.mine !== false && !snap.protected.has(p.pid) && !isNever(identify(p, snap.win).names);
    if (!ok) clean = false;
    return ok;
  };
  const add = (p) => {
    if (victims.has(p.pid) || !allowed(p)) return;
    victims.set(p.pid, p);
    for (const child of snap.children.get(p.pid) ?? []) add(child);
  };
  add(root);
  // If this server leads its own process group, take the members that lost their parent too.
  if (root.pgid && root.pgid === root.pid) {
    for (const p of snap.procs.values()) if (p.pgid === root.pid) add(p);
  }
  // On Windows an old process can point at a parent ID that was reused. taskkill /T could follow that.
  if (snap.win) {
    for (const p of snap.procs.values()) if (victims.has(p.ppid) && !victims.has(p.pid) && !/^conhost$/i.test(p.name)) clean = false;
  }
  return { list: [...victims.values()], clean };
}

/** The first process of the system, which adopts processes that lost their parent. "systemd --user" does too. */
function isInit(snap, p) {
  if (snap.win) return false;
  return p.name === 'systemd' || (p.pid === 1 && /^(launchd|init|tini|dumb-init|docker-init|catatonit)$/.test(p.name));
}

function isOrphan(snap, p) {
  const parent = parentOf(snap, p);
  if (!parent || isInit(snap, parent)) return true;
  return isCommandShell(parent, snap.win) && isOrphan(snap, parent);
}

function isService(snap, p) {
  const line = [p, ...ancestorsOf(snap, p)];
  if (line.some((up) => identify(up, snap.win).names.some((name) => SUPERVISOR.test(name)))) return true;
  if (snap.win) return p.session === 0 && line.some((up) => snap.services.has(up.pid));
  return line.some((up) => snap.services.has(up.pid));
}

/** Decides what a server is. The first match wins. */
function stateOf(snap, { p, top, ports, age, quietFor }) {
  if (ports.some((port) => snap.busy.has(port))) return ['human', 'Something is connected to it right now'];
  if (isService(snap, p)) return ['infected', 'Runs as a background service'];
  if (isOrphan(snap, top)) return ['zombie', 'Whatever started it is gone'];
  if (age > 3 * HOUR && quietFor > 3 * HOUR) return ['zombie', 'Running for over 3 hours, nobody connected'];
  return ['infected', 'Nobody connected, but it is not old enough to be sure'];
}

const WINDOWS_TOOLS = /\\appdata\\(roaming|local)\\(npm|npm-cache|nvm|fnm\w*|volta|pnpm|yarn|bun|corepack)(\\|$)|\\program files( \(x86\))?\\|\\nodejs$|\\nvm\w*\\|\\scoop\\|\\\.(volta|bun|nvm)\\/i;

/** Windows does not tell us the working folder, so read it from the paths in the command line. */
export function folderFromCommand(argv) {
  const { isAbsolute, dirname, normalize } = path.win32;
  for (const raw of argv.slice(1)) {
    const arg = raw.replace(/^file:\/\/\//i, '');
    if (!isAbsolute(arg) || !/^[a-z]:|^\\\\/i.test(arg)) continue;
    const file = normalize(arg);
    const at = file.toLowerCase().indexOf('\\node_modules\\');
    const folder = at > 0 ? file.slice(0, at) : SCRIPT_FILE.test(file) ? dirname(file) : '';
    if (folder && !WINDOWS_TOOLS.test(folder)) return folder;
  }
  return '';
}

const MARKERS = ['package.json', 'pyproject.toml', 'requirements.txt', 'manage.py', 'Gemfile', 'composer.json', 'deno.json', '.git'];

/** Nearest project folder at or above this one, but never the home folder itself. */
function findProject(folder, home = os.homedir()) {
  for (let dir = folder; dir && dir !== home && dir !== path.dirname(dir); dir = path.dirname(dir)) {
    if (MARKERS.some((file) => existsSync(path.join(dir, file)))) return dir;
  }
  return folder;
}

function readScripts(folder) {
  try {
    return Object.keys(JSON.parse(readFileSync(path.join(folder, 'package.json'), 'utf8')).scripts ?? {});
  } catch {
    return [];
  }
}

/** Folder names can contain anything, including terminal escape codes. */
const cleanName = (name) => name.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim() || 'unnamed';

function nameServer(snap, p, project) {
  const { basename, dirname } = snap.win ? path.win32 : path.posix;
  if (project && project !== snap.home && basename(project)) {
    const own = basename(project);
    // "web" on its own says nothing in a monorepo, so show "shop/web".
    const vague = /^(web|app|api|server|client|frontend|backend|www|site|docs|ui|admin)$/i.test(own);
    const above = basename(dirname(project));
    return cleanName(vague && above && dirname(project) !== snap.home ? `${above}/${own}` : own);
  }
  const id = identify(p, snap.win);
  return cleanName(id.module || baseName(id.script, snap.win) || baseName(p.argv[0], snap.win) || p.name);
}

/** Turns a snapshot of the system into the list of servers. */
export function buildServers(snap, { now = Date.now(), secret = '', quiet = new Map(), project = findProject, scripts = readScripts } = {}) {
  const groups = [];
  const candidates = findCandidates(snap).map((p) => ({ p, chain: climb(snap, p) }));
  const covers = (a, b) => a.chain.some((x) => x.pid === b.p.pid) || ancestorsOf(snap, b.p).some((x) => x.pid === a.chain.at(-1).pid);
  // Outermost first, so a server that started another one covers it: one project, one zombie.
  candidates.sort((a, b) => ancestorsOf(snap, a.p).length - ancestorsOf(snap, b.p).length || a.p.pid - b.p.pid);
  for (const candidate of candidates) {
    const group = groups.find((g) => covers(g, candidate));
    if (group) group.pids.push(candidate.p.pid);
    else groups.push({ ...candidate, pids: [candidate.p.pid] });
  }

  return groups.map(({ p, chain, pids }) => {
    const top = chain.at(-1);
    const ports = [...new Set(snap.listeners.filter((l) => pids.includes(l.pid)).map((l) => l.port))].sort((a, b) => a - b);
    const key = createHash('sha256').update([secret, p.pid, p.startId, p.cmd].join('\0')).digest('hex').slice(0, 16);
    if (ports.some((port) => snap.busy.has(port))) quiet.set(key, now);
    const age = Math.max(0, Math.round((now - p.start) / 1000));
    const quietFor = quiet.has(key) ? (now - quiet.get(key)) / 1000 : Infinity;
    const [state, why] = stateOf(snap, { p, top, ports, age, quietFor });

    const folderOf = (x) => snap.cwds.get(x.pid) || (snap.win ? folderFromCommand(x.argv) : '');
    const folder = chain.map(folderOf).find(Boolean) ?? '';
    const root = folder ? project(folder) : '';
    const { list, clean } = findVictims(snap, top);
    return {
      key, port: ports[0], ports, name: nameServer(snap, p, root), age, state, why,
      ram: list.reduce((sum, v) => sum + v.ram, 0),
      root: top.pid, clean, victims: list.map(({ pid, startId }) => ({ pid, startId })),
      revive: findRevive(snap, chain, [root, folderOf(top)], scripts),
    };
  }).sort((a, b) => b.ram - a.ram);
}

/** How to start it again: only for a script that is really in package.json. */
function findRevive(snap, chain, folders, scripts) {
  for (const link of [...chain].reverse()) {
    const pm = packageManager(link, snap.win);
    const found = pm && packageScript(pm);
    if (!found) continue;
    const cwd = folders.find((folder) => folder && scripts(folder).includes(found.script));
    // On Windows this goes through cmd.exe, so only plain arguments are allowed.
    if (cwd && !(snap.win && found.extra.some((arg) => !/^[\w:.,@/=+-]+$/.test(arg)))) return { ...found, cwd };
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// 4. Killing and bringing back
// ---------------------------------------------------------------------------------------------

const isAlive = (pid) => {
  try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; }
};

async function waitUntilGone(victims, ms) {
  const end = Date.now() + ms;
  while (victims.some((v) => isAlive(v.pid)) && Date.now() < end) await sleep(40);
  return victims.filter((v) => isAlive(v.pid));
}

async function killUnix({ victims }, reread) {
  const send = (list, signal) => {
    for (const { pid } of list) {
      try { process.kill(pid, signal); } catch { /* already gone, or not ours: the next scan tells */ }
    }
  };
  send(victims, 'SIGTERM');
  const left = await waitUntilGone(victims, 2000);
  if (!left.length) return;
  // Two seconds passed, so make sure these are still the same processes.
  const { procs } = await reread();
  const same = left.filter((v) => procs.get(v.pid)?.startId === v.startId);
  send(same, 'SIGKILL');
  await waitUntilGone(same, 1000);
}

async function killWindows({ root, clean, victims }) {
  const args = clean ? ['/PID', String(root), '/T', '/F'] : [...victims.flatMap((v) => ['/PID', String(v.pid)]), '/F'];
  await run('taskkill', args);
  await waitUntilGone(victims, 3000);
}

/** Starts a package script in its own group, so Ctrl+C in this terminal does not stop it. */
function startScript({ pm, script, extra, cwd }, port) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^npm_|^INIT_CWD$/i.test(name)));
  if (port) env.PORT = String(port);
  const args = ['run', script, ...(pm === 'npm' && extra.length ? ['--'] : []), ...extra];
  // stdin stays open because some dev servers quit when it closes.
  const options = { cwd, env, detached: true, stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true };
  const child = process.platform === 'win32'
    ? spawn('cmd.exe', ['/d', '/s', '/c', `"${[pm, ...args].join(' ')}"`], { ...options, windowsVerbatimArguments: true })
    : spawn(pm, args, options);
  child.unref();
  child.stdin?.on('error', () => {});
  child.stdin?.unref?.();
  return child;
}

const portWords = (ports) => (ports.length === 1 ? `Port ${ports[0]}` : `Ports ${ports.slice(0, -1).join(', ')} and ${ports.at(-1)}`);

export function createBackend({ read = process.platform === 'win32' ? readWindows : readUnix, cwds = readCwds,
  kill = process.platform === 'win32' ? killWindows : killUnix, start = startScript, build = {}, prep = {},
  score = { kills: 0, ram: 0, disk: 0 } } = {}) {
  const secret = randomBytes(16).toString('hex');
  const quiet = new Map();
  const graves = new Map();
  let last = { snap: null, servers: new Map() };
  let running = null;
  let queued = null;

  async function scan() {
    const snap = prepare(await read(), prep);
    const found = findCandidates(snap).flatMap((p) => climb(snap, p).map((link) => link.pid));
    snap.cwds = await cwds([...new Set(found)]);
    const servers = buildServers(snap, { secret, quiet, ...build });
    last = { snap, servers: new Map(servers.map((s) => [s.key, s])) };
    return last;
  }
  /** Joins a scan that is already running, so there is never more than one at a time. */
  const anyScan = () => (running ??= scan().finally(() => { running = null; }));
  /** A scan that starts after this call. Calls made while one is running share the next one. */
  const newScan = () => {
    if (!running) return anyScan();
    return (queued ??= running.catch(() => {}).then(() => { queued = null; return anyScan(); }));
  };

  return {
    demo: false,
    pollMs: process.platform === 'win32' ? 10000 : 4000,
    async list() {
      const { servers } = await anyScan();
      return { servers: [...servers.values()].map(publicServer), graves: publicGraves(graves), score };
    },
    async shoot(key, confirm) {
      if (!last.servers.has(key)) return { status: 404, error: 'That server is not in the list.' };
      const before = last.servers.get(key);
      const { snap, servers } = await newScan();
      const target = servers.get(key); // the key covers process ID, start time and command
      if (!target) return { result: 'gone', message: 'It is already gone.' };
      if (needsConfirm(target.state, confirm)) return askAgain(target);
      if (target.victims.some((v) => snap.protected.has(v.pid))) return { status: 409, error: 'That would stop kill -9mm itself.' };

      await kill(target, read);
      const after = (await newScan()).snap;
      if (target.victims.some((v) => after.procs.get(v.pid)?.startId === v.startId)) {
        return { result: 'alive', message: `${target.name} would not die. Try again, or stop it from its own terminal.` };
      }
      score.kills++;
      score.ram += target.ram;
      graves.set(key, { name: target.name, ports: target.ports, ram: target.ram, revive: target.revive ?? before.revive });
      const taken = target.ports.filter((port) => after.listeners.some((l) => l.port === port));
      const end = taken.length
        ? `but something else is now on ${portWords(taken).toLowerCase()}.`
        : `${portWords(target.ports)} ${target.ports.length === 1 ? 'is' : 'are'} free.`;
      return { result: 'killed', ram: target.ram, score, message: `${target.name} is dead${taken.length ? ', ' : '. '}${end}` };
    },
    async revive(key) {
      const grave = graves.get(key);
      if (!grave?.revive) return { status: 404, error: 'There is nothing to bring back.' };
      if (grave.busy) return { status: 409, error: 'It is already starting.' };
      const has = (snap, port) => snap.listeners.some((l) => l.port === port);
      grave.busy = true;
      try {
        const command = `${grave.revive.pm} run ${grave.revive.script}`;
        const taken = grave.ports.find((port) => has(last.snap, port));
        const { snap } = taken ? await newScan() : last;
        const still = grave.ports.find((port) => has(snap, port));
        if (still) return { result: 'failed', message: `Something else is using port ${still}. Stop that first.` };
        let ended = false;
        const child = start(grave.revive, grave.ports.length === 1 ? grave.ports[0] : 0);
        child.on('error', () => { ended = true; });
        child.on('exit', () => { ended = true; });
        for (const end = Date.now() + 30000; Date.now() < end && !ended; await sleep(400)) {
          if (!grave.ports.every((port) => has(last.snap, port))) await newScan();
          if (!grave.ports.every((port) => has(last.snap, port))) continue;
          graves.delete(key);
          score.kills = Math.max(0, score.kills - 1);
          score.ram = Math.max(0, score.ram - grave.ram);
          return { result: 'revived', score, message: `${grave.name} is back on ${portWords(grave.ports).toLowerCase()}.` };
        }
        const problem = ended ? 'stopped again right away' : `did not open ${portWords(grave.ports).toLowerCase()} in 30 seconds`;
        return { result: 'failed', message: `${grave.name} ${problem}. Run "${command}" yourself to see why.` };
      } finally {
        grave.busy = false;
      }
    },
  };
}

/** Only these fields ever leave this process. Process IDs and folders do not. */
const publicServer = ({ key, port, ports, name, ram, age, state, why }) => ({ key, port, ports, name, ram, age, state, why });
const publicGraves = (graves) => [...graves].reverse().map(([key, g]) => ({ key, name: g.name, ports: g.ports, canRevive: Boolean(g.revive) }));

/** Two clicks for anything that is not clearly forgotten. A "yes" for "not sure" is not a "yes" for "in use". */
const needsConfirm = (state, confirm) => state !== 'zombie' && confirm !== state && confirm !== 'human';
const askAgain = ({ state, name }) => ({
  result: 'confirm', state,
  message: `${name} ${state === 'human' ? 'is in use right now' : 'might still be needed'}. Click again to shoot it anyway.`,
});

// ---------------------------------------------------------------------------------------------
// 5. Junk in projects
//
// Nothing is deleted from a project. A folder is first renamed into a graveyard next to the
// projects, and only wipe() can delete, and only from there. When in doubt, leave it alone.
// ---------------------------------------------------------------------------------------------

const OLD_DAYS = 30;
const MIN_JUNK = MB;
const GRAVEYARD = '.kill-9mm-graveyard';
const GRAVE_ID = /^[0-9a-f]{16}$/;
const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'];
const FRAMEWORKS = {
  '.next': ['next'],
  '.nuxt': ['nuxt', 'nuxt3', 'nuxt-nightly'],
  '.svelte-kit': ['@sveltejs/kit'],
  '.parcel-cache': ['parcel', 'parcel-bundler', '@parcel/core'],
  '.angular': ['@angular/core', '@angular/cli'],
};
const MARKED_CACHES = ['.pytest_cache', '.mypy_cache', '.ruff_cache'];
const CACHE_TAG = 'Signature: 8a477f597d28d172789f06886806bc55';
/** The only folder names that can ever be buried. */
const JUNK_NAMES = new Set(['node_modules', ...Object.keys(FRAMEWORKS), 'target', ...MARKED_CACHES]);
/** Never searched, because what is inside may be a finished build or a Python environment. */
const NOT_ENTERED = new Set(['dist', 'build', 'out', 'node_modules']);
/** What package managers and build tools put next to the packages. */
const TOOL_FILES = new Set(['.package-lock.json', '.yarn-integrity', '.yarn-state.yml', '.modules.yaml', '.pnpm-workspace-state.json',
  '.pnpm-workspace-state-v1.json', '.DS_Store', 'Thumbs.db']);
const TOOL_FOLDERS = new Set(['.bin', '.cache', '.pnpm', '.bun', '.store', '.vite', '.vite-temp', '.vitest', '.prisma', '.astro', '.nx', '.turbo', '.nitro']);
const SYSTEM_NOISE = new Set(['.DS_Store', 'Thumbs.db', 'desktop.ini']);

/** Thrown by judge() and its helpers. The message is the reason shown under "Left alone". */
class Leave extends Error {}
class Cancelled extends Error {}

const daysSince = (time, now) => Math.floor((now - time) / (DAY * 1000));

/** Rule S12. Returns why a folder may not be searched, or nothing if it is fine. */
export function whyNotSearch(folder, { home, win = false }) {
  const p = win ? path.win32 : path.posix;
  const fold = (text) => (win ? text.toLowerCase() : text);
  const [dir, own] = [fold(p.resolve(folder)), fold(home)];
  const parts = dir.split(p.sep).filter(Boolean);
  const isIn = (a, b) => a === b || a.startsWith(b.endsWith(p.sep) ? b : b + p.sep);
  if (win && dir.startsWith('\\\\')) return 'Network folders are not searched.';
  if (dir === own) return 'That is your whole home folder. Pick the folder your projects are in.';
  if (isIn(own, dir)) return 'That is too big and has system folders in it. Pick the folder your projects are in.';
  if (parts.includes('node_modules')) return 'That is inside a node_modules folder. Pick the folder your projects are in.';
  if (parts.some((part) => part.startsWith('.'))) return 'Hidden folders are not searched.';
  if (parts.some((part) => part.toLowerCase() === 'appdata')) return 'App data is not searched.';
  const system = 'That belongs to the system or to an installed app, so it is not searched.';
  if (win) {
    const inDrive = parts.slice(1);
    if (/^(windows|program files|program files \(x86\)|programdata|\$recycle\.bin|system volume information|recovery|perflogs|windows\.old)$/.test(inDrive[0] ?? '')) return system;
    if (inDrive[0] === 'users' && inDrive.length < 3) return system;
    return '';
  }
  if (isIn(dir, p.join(own, 'Library'))) return 'App data is not searched.';
  if (isIn(dir, own)) return '';
  if (/^\/mnt\/c(\/(windows|program files|program files \(x86\)|programdata|users(\/[^/]+)?))?$/i.test(dir)) return system; // Windows seen from WSL
  if (/^\/(private\/tmp|run\/media\/[^/]+\/[^/]+)(\/|$)/.test(dir)) return '';
  if (/^\/(Volumes|mnt|media|home|Users)(\/|$)/.test(dir)) return parts.length > 1 ? '' : system;
  const first = parts[0] ?? '';
  if (!first || /^(System|Library|Applications|Network|cores|private|bin|boot|dev|etc|lib.*|nix|opt|proc|root|run|sbin|snap|sys|usr|var)$/.test(first)) return system;
  return '';
}

/** A real folder, exactly where it seems to be, on the expected disk. */
async function realFolder(folder, dev) {
  const info = await fs.lstat(folder);
  if (info.isSymbolicLink()) throw new Leave('It is a link to another place.');
  if (!info.isDirectory()) throw new Leave('It is not a folder.');
  if (dev !== undefined && info.dev !== dev) throw new Leave('It is on another disk.');
  if (await fs.realpath(folder) !== folder) throw new Leave('It is really somewhere else on the disk.');
  return info;
}
const isMissing = (error) => error.code === 'ENOENT' || error.code === 'ENOTDIR';
async function lstatOrNull(file) {
  try { return await fs.lstat(file); } catch (error) { if (isMissing(error)) return null; throw error; }
}
const isRealFile = async (file) => Boolean((await lstatOrNull(file))?.isFile());

/** Visits everything below a folder. Links are handed to "see" as links and are never entered. */
async function crawl(top, { dev, check = () => {}, enter = () => true, see }) {
  const stack = [top];
  while (stack.length) {
    const dir = stack.pop();
    const names = await fs.readdir(dir);
    for (let i = 0; i < names.length; i += 64) {
      check();
      await Promise.all(names.slice(i, i + 64).map(async (name) => {
        const full = path.join(dir, name);
        const info = await fs.lstat(full);
        if (!info.isDirectory() || info.isSymbolicLink()) return see(full, name, info);
        if (info.dev !== dev) throw new Leave('Another disk is mounted inside it.');
        if (await enter(full, name)) stack.push(full);
      }));
    }
  }
}

const spaceOf = (info) => (info.blocks === undefined ? info.size : info.blocks * 512);

/** Size that would really come back, and the newest file inside. */
async function measure(folder, { dev, check, sharedStore }) {
  let size = 0;
  let shared = 0;
  let newest = 0;
  const linked = new Map(); // files with several names: they only free space when every name is in here
  await crawl(folder, {
    dev, check,
    enter(full, name) {
      if (name === '.git') throw new Leave(`${path.relative(folder, path.dirname(full)) || 'It'} has its own .git, so someone may be working on it.`);
      return true;
    },
    async see(full, name, info) {
      if (name === '.git') throw new Leave(`${path.relative(folder, path.dirname(full)) || 'It'} has its own .git, so someone may be working on it.`);
      if (info.isSymbolicLink()) return;
      if (!SYSTEM_NOISE.has(name)) newest = Math.max(newest, info.mtimeMs);
      const space = spaceOf(info);
      if (info.nlink > 1) {
        const { ino } = await fs.lstat(full, { bigint: true });
        const seen = linked.get(ino) ?? { left: info.nlink, space };
        seen.left--;
        linked.set(ino, seen);
      } else if (sharedStore && !/[\\/]node_modules[\\/]\.(cache|vite)[\\/]/.test(full)) shared += space;
      else size += space;
    },
  });
  for (const { left, space } of linked.values()) {
    if (left > 0) shared += space;
    else size += space;
  }
  return { size, shared, newest };
}

async function readPackage(folder) {
  try {
    const data = JSON.parse(await fs.readFile(path.join(folder, 'package.json'), 'utf8'));
    return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}

async function hasLockfile(folder) {
  for (const name of LOCKFILES) {
    const info = await lstatOrNull(path.join(folder, name));
    if (info?.isFile() && info.size > 0) return true;
  }
  return false;
}

/** The "packages" patterns of an npm, yarn, bun or pnpm workspace, or null if this is not one. */
async function workspacePatterns(folder) {
  const { workspaces } = (await readPackage(folder)) ?? {};
  const listed = Array.isArray(workspaces) ? workspaces : workspaces?.packages;
  if (Array.isArray(listed)) return listed.filter((item) => typeof item === 'string');
  let text;
  try { text = await fs.readFile(path.join(folder, 'pnpm-workspace.yaml'), 'utf8'); } catch { return null; }
  const lines = text.split(/\r?\n/);
  const found = [];
  for (let i = lines.findIndex((line) => /^packages:\s*(#.*)?$/.test(line)) + 1; i > 0 && i < lines.length; i++) {
    const item = /^\s*-\s+(['"]?)([^'"#]+?)\1\s*(#.*)?$/.exec(lines[i]);
    if (item) found.push(item[2]);
    else if (lines[i].trim() && !lines[i].trim().startsWith('#')) break;
  }
  return found;
}

/** Knows * and ** and a leading "!". Anything fancier does not match, so that project is left alone. */
export function inWorkspace(patterns, relative) {
  const place = relative.replaceAll('\\', '/');
  const matches = (pattern) => {
    const clean = pattern.replace(/^!/, '').replace(/^\.\//, '').replace(/\/+$/, '');
    if (/[{}[\]?()]/.test(clean)) return pattern.startsWith('!'); // not understood: take the careful answer
    const regex = clean.split('/').map((part) => (part === '**' ? '.*' : part.replace(/[.+^$|\\]/g, '\\$&').replace(/\*/g, '[^/]*'))).join('/');
    return new RegExp(`^${regex.replaceAll('/.*/', '/(.*/)?')}$`).test(place);
  };
  return patterns.some((p) => !p.startsWith('!') && matches(p)) && !patterns.some((p) => p.startsWith('!') && matches(p));
}

async function findWorkspace(project, home) {
  let dir = path.dirname(project);
  for (let i = 0; i < 8 && dir !== path.dirname(dir) && dir !== home; i++, dir = path.dirname(dir)) {
    const patterns = await workspacePatterns(dir);
    if (patterns && inWorkspace(patterns, path.relative(dir, project))) return dir;
  }
  return '';
}

/** Rule 1: the project has to prove that the folder can be made again. Returns the folder that counts as "the project". */
async function proveJunk(folder, name, home) {
  const project = path.dirname(folder);
  if (name === 'target') {
    if (!(await isRealFile(path.join(project, 'Cargo.toml')))) throw new Leave('There is no Cargo.toml next to it, so this can be a normal folder.');
    if (!(await isRealFile(path.join(project, 'Cargo.lock')))) throw new Leave('There is no Cargo.lock, so it could not be built again exactly.');
  }
  if (name === 'target' || MARKED_CACHES.includes(name)) {
    let tag = '';
    if (await isRealFile(path.join(folder, 'CACHEDIR.TAG'))) tag = await fs.readFile(path.join(folder, 'CACHEDIR.TAG'), 'utf8');
    if (!tag.startsWith(CACHE_TAG)) throw new Leave('It has no cache marker file, so this can be a normal folder.');
    return project;
  }
  const pack = await readPackage(project);
  if (!pack) throw new Leave('The package.json next to it is missing or cannot be read.');
  const workspace = await findWorkspace(project, home);
  if (name === 'node_modules') {
    if (!(await hasLockfile(project)) && !(workspace && (await hasLockfile(workspace)))) {
      throw new Leave('There is no lockfile, so the same packages could not be installed again.');
    }
  } else if (!FRAMEWORKS[name].some((dep) => pack.dependencies?.[dep] || pack.devDependencies?.[dep])) {
    throw new Leave(`The package.json does not use ${FRAMEWORKS[name][0]}, so something else made this folder.`);
  }
  return workspace || project;
}

/** Rule 3: only packages in here. Anything else can be somebody's work. */
async function onlyPackages(folder) {
  const checkFolder = async (full, shown) => {
    const info = await fs.lstat(full);
    if (info.isSymbolicLink()) return;
    if (!info.isDirectory()) throw new Leave(`There is a loose file in it: ${shown}`);
    if (!(await isRealFile(path.join(full, 'package.json')))) throw new Leave(`${shown} has no package.json, so it is not a package.`);
  };
  for (const name of await fs.readdir(folder)) {
    const full = path.join(folder, name);
    if (TOOL_FILES.has(name) || TOOL_FOLDERS.has(name)) {
      const info = await fs.lstat(full);
      if (info.isSymbolicLink() || info.isDirectory() === TOOL_FOLDERS.has(name)) continue;
    }
    if (name.startsWith('@') && (await fs.lstat(full)).isDirectory()) {
      for (const inner of await fs.readdir(full)) {
        if (!SYSTEM_NOISE.has(inner)) await checkFolder(path.join(full, inner), `${name}/${inner}`);
      }
    } else await checkFolder(full, name);
  }
}

/** Full path of a program. On Windows the current folder must never be searched, it could hold a fake git.exe. */
function findProgram(name, win = process.platform === 'win32') {
  if (!win) return name;
  for (const dir of safePath(process.env.PATH ?? process.env.Path)) {
    const file = path.join(dir, `${name}.exe`);
    if (existsSync(file)) return file;
  }
  return '';
}

/** Rule 4. A project cannot make git run a command of its own: fsmonitor is off. */
async function notInGit(folder) {
  const project = path.dirname(folder);
  let repo = false;
  for (let dir = project; !repo && dir !== path.dirname(dir); dir = path.dirname(dir)) repo = (await lstatOrNull(path.join(dir, '.git'))) !== null;
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^GIT_/i.test(key)));
  Object.assign(env, { LC_ALL: 'C', GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' });
  const git = findProgram('git');
  const args = ['-c', 'core.fsmonitor=false', '-C', project, 'ls-files', '-z', '--', path.basename(folder)];
  const result = git ? await run(git, args, { env, cwd: os.homedir() }).catch(() => null) : null;
  if (result?.stdout) throw new Leave('Git has files from it, so it is part of the project.');
  if (repo && result?.code !== 0) throw new Leave('Git could not check whether it is saved in the project.');
}

/** Rule 5. Finds a running program that was started in this project or that mentions its path. */
export function whoUses(folder, snap, exists = existsSync) {
  const fold = (text) => (snap.win ? text.replaceAll('/', '\\').toLowerCase() : text);
  const sep = snap.win ? '\\' : '/';
  const want = fold(folder);
  for (const p of snap.procs.values()) {
    // This tool and the npx that started it do not count. Its terminal can be the one inside your editor, so
    // there only the working folder does not count: an editor that has this project open is still using it.
    const parent = snap.protected.has(p.pid);
    if (p.mine === false || (parent && /kill-9mm/.test(p.cmd))) continue;
    const cwd = parent ? '' : fold(snap.cwds.get(p.pid) ?? '');
    if (cwd === want || cwd.startsWith(want + sep)) return p.name;
    const text = fold(`${p.cmd}\n${p.exe ?? ''}`);
    for (let at = text.indexOf(want); at >= 0; at = text.indexOf(want, at + 1)) {
      const next = text[at + want.length];
      if (next === undefined || next === sep || /[\s"']/.test(next)) return p.name;
    }
    // Windows does not say where "node server.js" was started. If that file exists here, assume it was here.
    if (snap.win) {
      const { runtime, script } = identify(p, true);
      if (runtime && script && !path.win32.isAbsolute(script) && exists(path.win32.join(folder, script))) return p.name;
    }
  }
  return '';
}

/** Rule 6. Newest file of the project. Installed packages have their own check. */
async function newestFile(scope, { dev, check, now }) {
  let newest = 0;
  const note = (full, info) => {
    if (daysSince(info.mtimeMs, now) < OLD_DAYS) {
      const days = Math.max(0, daysSince(info.mtimeMs, now));
      throw new Leave(`${path.relative(scope, full)} changed ${days === 0 ? 'today' : days === 1 ? 'yesterday' : `${days} days ago`}.`);
    }
    newest = Math.max(newest, info.mtimeMs);
  };
  for (const file of ['.git/index', '.git/HEAD', '.git/logs/HEAD']) {
    const info = await lstatOrNull(path.join(scope, file));
    if (info?.isFile()) note(path.join(scope, file), info);
  }
  await crawl(scope, {
    dev, check,
    enter: (full, name) => name !== 'node_modules' && name !== '.git' && name !== GRAVEYARD,
    see: (full, name, info) => { if (!info.isSymbolicLink() && !SYSTEM_NOISE.has(name)) note(full, info); },
  });
  return newest;
}

/** pnpm and bun can share files with their store in a way that no file size shows. Then we do not count them. */
async function hasSharedStore(folder, scope) {
  const state = path.join(folder, '.modules.yaml');
  if (await isRealFile(state)) {
    const store = /"?storeDir"?\s*:\s*['"]?([^'"\n,]+)/.exec(await fs.readFile(state, 'utf8'))?.[1].trim();
    return !store || existsSync(store.replaceAll('\\\\', '\\'));
  }
  if (await isRealFile(path.join(folder, '.package-lock.json')) || await isRealFile(path.join(folder, '.yarn-integrity'))) return false;
  const project = path.dirname(folder);
  if (![project, scope].some((dir) => existsSync(path.join(dir, 'bun.lock')) || existsSync(path.join(dir, 'bun.lockb')))) return false;
  const root = process.env.BUN_INSTALL || path.join(os.homedir(), '.bun');
  return existsSync(process.env.BUN_INSTALL_CACHE_DIR || path.join(root, 'install', 'cache'));
}

/**
 * Every rule for junk. Returns { size, days } for real junk and null when it is too
 * small to matter. In every other case it throws Leave with the reason. Never loosen this.
 */
async function judge(folder, { dev, snap, home, now, check, memo = new Map() }) {
  const name = path.basename(folder);
  if (!JUNK_NAMES.has(name)) throw new Leave('It is not on the list of folders that can be buried.');
  const once = (what, scope, work) => {
    const key = `${what}\0${scope}`;
    if (!memo.has(key)) memo.set(key, work());
    return memo.get(key);
  };
  try {
    const before = await realFolder(folder, dev);
    const scope = await proveJunk(folder, name, home);
    if (name === 'node_modules') await onlyPackages(folder);
    await notInGit(folder);
    const user = await once('uses', scope, async () => whoUses(scope, snap));
    if (user) throw new Leave(`${cleanName(user)} is running in this project.`);
    const projectTime = await once('newest', scope, () => newestFile(scope, { dev: before.dev, check, now }));
    const found = await measure(folder, { dev, check, sharedStore: name === 'node_modules' && await hasSharedStore(folder, scope) });
    const days = daysSince(Math.max(projectTime, found.newest), now);
    if (days < OLD_DAYS) throw new Leave(days < 1 ? 'Something in it changed today.' : `Something in it changed ${days === 1 ? 'yesterday' : `${days} days ago`}.`);
    if (found.size < MIN_JUNK) {
      if (found.shared < MIN_JUNK) return null;
      throw new Leave('Its files are shared with a package store, so deleting it frees almost nothing.');
    }
    return { size: found.size, days, ino: before.ino };
  } catch (error) {
    if (error instanceof Leave || error instanceof Cancelled) throw error;
    throw new Leave(isMissing(error) ? 'It changed while I was looking.' : `It could not be checked (${error.code ?? 'unknown error'}).`);
  }
}

/** Everything that is running, with working folders where the system tells us. */
async function readActivity({ read = process.platform === 'win32' ? readWindows : readUnix, cwds = readCwds, prep = {} } = {}) {
  const snap = prepare(await read(), prep);
  if (snap.win) return snap;
  snap.cwds = await cwds([...snap.procs.values()].filter((p) => p.mine).map((p) => p.pid));
  if (!snap.cwds.size) throw new Problem('I could not see which folders are in use, so nothing can be buried now.');
  return snap;
}

/**
 * The only function in this tool that deletes. It removes links as links. Before it enters any folder
 * it checks that the folder is really there, on the same disk, and it stops when that is not so.
 * Returns the space that came back.
 */
async function wipe(folder, inside) {
  const { dev } = await realFolder(inside);
  if (path.dirname(folder) !== inside) throw new Leave('It is not where it should be.');
  let freed = 0;
  const removeOne = async (full, info) => {
    try {
      await fs.unlink(full);
    } catch (error) {
      if (!(info.isSymbolicLink() && error.code === 'EPERM')) throw error;
      await fs.rmdir(full); // some Windows links are removed this way. It never removes what they point to
    }
    if (info.nlink === 1 && info.isFile()) freed += spaceOf(info);
  };
  const enter = async (dir) => {
    const own = await realFolder(dir, dev);
    if (process.platform !== 'win32' && (own.mode & 0o700) !== 0o700) await fs.chmod(dir, 0o700);
    const names = await fs.readdir(dir);
    const folders = [];
    for (let i = 0; i < names.length; i += 32) {
      await Promise.all(names.slice(i, i + 32).map(async (name) => {
        const full = path.join(dir, name);
        const info = await fs.lstat(full);
        if (info.isDirectory() && !info.isSymbolicLink()) folders.push(full);
        else await removeOne(full, info);
      }));
    }
    for (const next of folders) await enter(next);
    await fs.rmdir(dir);
  };
  await enter(folder);
  return freed;
}

/** Rule S11. Wipes a temp folder full of links and checks that what they point to is still there. */
async function proveLinksAreSafe() {
  const base = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'kill-9mm-test-')));
  const [doomed, keep] = [path.join(base, 'doomed'), path.join(base, 'keep')];
  const kept = async () => JSON.stringify([
    await fs.readdir(keep), await fs.readdir(path.join(keep, 'inner')),
    await fs.readFile(path.join(keep, 'a.txt'), 'utf8'), await fs.readFile(path.join(keep, 'inner', 'b.txt'), 'utf8'),
  ]);
  try {
    await fs.mkdir(path.join(doomed, 'deep', 'deeper'), { recursive: true });
    await fs.mkdir(path.join(keep, 'inner'), { recursive: true });
    await fs.writeFile(path.join(keep, 'a.txt'), 'keep a');
    await fs.writeFile(path.join(keep, 'inner', 'b.txt'), 'keep b');
    await fs.writeFile(path.join(doomed, 'deep', 'c.txt'), 'delete me');
    const kind = process.platform === 'win32' ? 'junction' : 'dir';
    await fs.symlink(keep, path.join(doomed, 'link'), kind);
    await fs.symlink(path.join(keep, 'inner'), path.join(doomed, 'deep', 'deeper', 'link'), kind);
    if (process.platform !== 'win32') await fs.symlink(path.join(keep, 'a.txt'), path.join(doomed, 'deep', 'file-link'));
    const before = await kept();
    await wipe(doomed, base);
    if ((await lstatOrNull(doomed)) !== null || (await kept()) !== before) return false;
    await wipe(keep, base);
    await fs.rmdir(base);
    return true;
  } catch {
    return false;
  }
}

/** Which folder a buried item came from. The saved path is not trusted, so it is checked from scratch. */
function graveTarget(root, from) {
  if (typeof from !== 'string' || !from || from.length > 4000 || /[\0\\]/.test(from)) return '';
  const parts = from.split('/');
  if (parts.some((part) => !part || part === '.' || part === '..' || /[:*?"<>|]/.test(process.platform === 'win32' ? part : ''))) return '';
  if (!JUNK_NAMES.has(parts.at(-1)) || parts.slice(0, -1).some((part) => part.startsWith('.') || part === 'node_modules')) return '';
  const target = path.join(root, ...parts);
  return startsWithFolder(target, root, process.platform === 'win32') ? target : '';
}

export function createJunk({ activity = readActivity, home = os.homedir(), score = { kills: 0, ram: 0, disk: 0 }, clock = Date.now,
  prove = proveLinksAreSafe } = {}) {
  const secret = randomBytes(16).toString('hex');
  const makeKey = (...parts) => createHash('sha256').update([secret, ...parts].join('\0')).digest('hex').slice(0, 16);
  const win = process.platform === 'win32';
  let state = { root: '', dev: 0, scanning: false, folders: 0, stopped: false, items: new Map(), left: [], small: 0, graves: new Map(), warning: '' };
  let suggestions = null;
  let proven = null;
  let job = null;

  /** One step at a time, so an undo can never meet a delete. */
  async function alone(work) {
    if (job || state.scanning) return { status: 409, error: 'Wait until the current step is done.' };
    job = work();
    try { return await job; } finally { job = null; }
  }

  async function openRoot(input) {
    let folder = String(input ?? '').trim().replace(/^(["'])(.*)\1$/, '$2');
    if (!folder) throw new Problem('Type the folder your projects are in.');
    if (/^~($|[\\/])/.test(folder)) folder = path.join(home, folder.slice(1));
    if (folder.includes('\0') || !path.isAbsolute(folder)) throw new Problem(`Use the full path of the folder, like ${path.join(home, 'projects')}`);
    let root;
    let info;
    try {
      root = await fs.realpath(path.resolve(folder));
      info = await fs.lstat(root);
    } catch {
      throw new Problem('I cannot find that folder.');
    }
    if (!info.isDirectory()) throw new Problem('That is a file, not a folder.');
    const why = whyNotSearch(root, { home: await fs.realpath(home).catch(() => home), win });
    if (why) throw new Problem(why);
    return { root, dev: info.dev };
  }

  const shown = (full, root) => {
    const relative = path.relative(root, full).split(path.sep).map(cleanName);
    return (relative.length < 2 ? [cleanName(path.basename(root) || root), ...relative] : relative).join('/');
  };

  const context = async (dev, check = () => {}) => ({
    dev, check, snap: await activity(), home: await fs.realpath(home).catch(() => home), now: clock(), memo: new Map(),
  });

  /** The graveyard folder, only if it is a real folder in the right place. */
  async function openGraveyard(root, dev, create = false) {
    const yard = path.join(root, GRAVEYARD);
    if (!(await lstatOrNull(yard))) {
      if (!create) return '';
      await fs.mkdir(yard);
      await fs.writeFile(path.join(yard, '.gitignore'), '*\n');
    }
    try {
      await realFolder(yard, dev);
    } catch {
      throw new Leave(`${GRAVEYARD} is not a normal folder here, so it is not used.`);
    }
    return yard;
  }

  async function readGraves(root, dev) {
    const graves = new Map();
    const yard = await openGraveyard(root, dev);
    if (!yard) return graves;
    for (const id of await fs.readdir(yard)) {
      if (!GRAVE_ID.test(id)) continue;
      const dir = path.join(yard, id);
      try {
        await realFolder(dir, dev);
        await realFolder(path.join(dir, 'item'), dev);
        const file = path.join(dir, 'info.json');
        const info = await fs.lstat(file);
        if (!info.isFile() || info.size > 8192) continue;
        const saved = JSON.parse(await fs.readFile(file, 'utf8'));
        const target = graveTarget(root, saved.from);
        const partial = (await lstatOrNull(path.join(dir, 'emptying'))) !== null;
        graves.set(makeKey('grave', dir), {
          id, dir, target, partial, size: Number.isFinite(saved.size) && saved.size > 0 ? saved.size : 0,
          path: target ? shown(target, root) : 'a folder from an unknown place',
        });
      } catch { /* not something we buried, so leave it alone */ }
    }
    return graves;
  }

  async function search(mine) {
    const check = () => { if (mine.cancel) throw new Cancelled(); };
    const look = async (full, name, ctx) => {
      try {
        const verdict = await judge(full, ctx);
        if (!verdict) mine.small++;
        else {
          const key = makeKey('junk', full, verdict.ino);
          mine.items.set(key, { key, full, path: shown(full, mine.root), size: verdict.size, days: verdict.days });
        }
        return true;
      } catch (error) {
        if (error instanceof Cancelled) throw error;
        mine.left.push({ path: shown(full, mine.root), reason: error.message });
        return false;
      }
    };
    try {
      try { mine.graves = await readGraves(mine.root, mine.dev); } catch (error) { mine.warning = error.message; }
      const ctx = await context(mine.dev, check);
      const stack = [mine.root];
      while (stack.length) {
        check();
        const dir = stack.pop();
        let entries;
        try {
          entries = await fs.readdir(dir, { withFileTypes: true });
        } catch (error) {
          if (dir === mine.root) throw new Problem(`I cannot read that folder (${error.code}).`);
          mine.left.push({ path: shown(dir, mine.root), reason: 'I am not allowed to read this folder.' });
          continue;
        }
        mine.folders++;
        if (entries.some((entry) => entry.name === 'pyvenv.cfg')) continue; // a Python environment
        for (const { name, ...rest } of entries.map((entry) => ({ name: entry.name, dir: entry.isDirectory(), link: entry.isSymbolicLink() }))) {
          const full = path.join(dir, name);
          if (JUNK_NAMES.has(name) && (rest.dir || rest.link)) {
            const isJunk = await look(full, name, ctx);
            if (isJunk || name !== 'target' || !rest.dir || existsSync(path.join(dir, 'Cargo.toml'))) continue;
          }
          if (!rest.dir || name.startsWith('.') || NOT_ENTERED.has(name) || /\.(app|framework|bundle|xcodeproj|photoslibrary)$/i.test(name)) continue;
          if (whyNotSearch(full, { home: ctx.home, win })) continue;
          const info = await lstatOrNull(full);
          if (info?.isDirectory() && !info.isSymbolicLink() && info.dev === mine.dev) stack.push(full);
        }
      }
    } catch (error) {
      if (error instanceof Cancelled) mine.stopped = true;
      else mine.warning = error instanceof Problem ? error.message : 'Something went wrong while looking. Try again.';
    } finally {
      mine.scanning = false;
    }
  }

  async function removeGrave(grave) {
    for (const name of ['emptying', 'info.json']) await fs.unlink(path.join(grave.dir, name)).catch(() => {});
    await fs.rmdir(grave.dir);
    const yard = path.dirname(grave.dir);
    if ((await fs.readdir(yard)).every((name) => name === '.gitignore')) {
      await fs.unlink(path.join(yard, '.gitignore')).catch(() => {});
      await fs.rmdir(yard).catch(() => {});
    }
  }

  const notNow = (message) => ({ result: 'left', message });

  return {
    /** Starts looking and answers right away. Ask junk() how far it is. */
    async scan(folder) {
      if (job || state.scanning) return { status: 409, error: 'Wait until the current step is done.' };
      let opened;
      try { opened = await openRoot(folder); } catch (error) {
        if (error instanceof Problem) return { status: 400, error: error.message };
        throw error;
      }
      state = { ...opened, scanning: true, cancel: false, stopped: false, folders: 0, items: new Map(), left: [], small: 0, graves: new Map(), warning: '' };
      state.done = search(state);
      return { result: 'started' };
    },
    async cancel() {
      state.cancel = true;
      return { result: 'cancelled' };
    },
    finished: () => state.done,
    async junk() {
      suggestions ??= suggestFolders(home, win);
      return {
        folder: state.root, suggestions, scanning: state.scanning, stopped: state.stopped, folders: state.folders, small: state.small, warning: state.warning,
        items: [...state.items.values()].map(({ key, path: where, size, days }) => ({ key, path: where, size, days })).sort((a, b) => b.size - a.size),
        left: state.left.slice(0, 500), leftCount: state.left.length,
        graves: [...state.graves].map(([key, g]) => ({ key, path: g.path, size: g.size, canUndo: Boolean(g.target) && !g.partial })),
        score,
      };
    },
    async bury(key, confirm) {
      const item = state.items.get(key);
      if (!item) return { status: 404, error: 'That folder is not in the list.' };
      if (!confirm) {
        return { result: 'confirm', message: `${item.path}, ${sizeText(item.size)}, project not touched for ${item.days} days. Click again to bury it. You can undo.` };
      }
      return alone(async () => {
        const leave = (reason) => {
          state.items.delete(key);
          state.left.unshift({ path: item.path, reason });
          return notNow(`${item.path} was left alone. ${reason}`);
        };
        let verdict;
        let yard;
        let from;
        try {
          const again = await openRoot(state.root);
          if (again.root !== state.root || again.dev !== state.dev) return leave('The folder you scanned has changed.');
          verdict = await judge(item.full, await context(state.dev));
          if (!verdict) return leave('It is almost empty now.');
          if (makeKey('junk', item.full, verdict.ino) !== key) return leave('It is a different folder now.');
          from = path.relative(state.root, item.full).split(path.sep).join('/');
          if (graveTarget(state.root, from) !== item.full) return leave('Its path has unusual characters, so undo could not find it again.');
          yard = await openGraveyard(state.root, state.dev, true);
        } catch (error) {
          if (error instanceof Leave || error instanceof Problem) return leave(error.message);
          return leave(`It could not be checked (${error.code ?? 'unknown error'}).`);
        }
        const id = randomBytes(8).toString('hex');
        const grave = { id, dir: path.join(yard, id), target: item.full, partial: false, size: verdict.size, path: item.path };
        const resting = path.join(grave.dir, 'item');
        try {
          await fs.mkdir(grave.dir);
          await fs.writeFile(path.join(grave.dir, 'info.json'), JSON.stringify({ from, size: verdict.size, days: verdict.days, buried: new Date(clock()).toISOString() }), { flag: 'wx' });
          await renamePatiently(item.full, resting);
        } catch (error) {
          await removeGrave(grave).catch(() => {});
          return notNow(/^(EBUSY|EPERM|EACCES)$/.test(error.code) ? 'Something is holding it open, so I left it alone.' : `${item.path} could not be moved, so I left it alone.`);
        }
        // Make sure that what moved is the folder we checked, and not something swapped in at the last moment.
        const moved = await fs.lstat(resting);
        if (!moved.isDirectory() || moved.isSymbolicLink() || moved.ino !== verdict.ino) {
          await fs.rename(resting, item.full);
          await removeGrave(grave).catch(() => {});
          return leave('It changed at the last moment.');
        }
        state.items.delete(key);
        state.graves.set(makeKey('grave', grave.dir), grave);
        score.kills++;
        return { result: 'buried', size: verdict.size, score, message: `Buried ${item.path}. The space comes back when you empty the graveyard.` };
      });
    },
    async unbury(key) {
      const grave = state.graves.get(key);
      if (!grave) return { status: 404, error: 'That is not in the graveyard.' };
      return alone(async () => {
        if (grave.partial) return notNow('Part of it is already deleted, so it cannot be put back.');
        if (!grave.target) return notNow('I do not know where this came from, so I cannot put it back.');
        const project = path.dirname(grave.target);
        try {
          await openGraveyard(state.root, state.dev);
          await realFolder(path.join(grave.dir, 'item'), state.dev);
        } catch {
          return notNow('It is not in the graveyard anymore.');
        }
        try {
          await realFolder(project, state.dev);
        } catch {
          return notNow('The project it came from is gone or has moved, so I left it in the graveyard.');
        }
        if (await lstatOrNull(grave.target)) return notNow(`There is a new ${path.basename(grave.target)} in that project, so I did not overwrite it.`);
        try {
          await renamePatiently(path.join(grave.dir, 'item'), grave.target);
        } catch {
          return notNow('It could not be moved back. It is still in the graveyard.');
        }
        await removeGrave(grave).catch(() => {});
        state.graves.delete(key);
        score.kills = Math.max(0, score.kills - 1);
        // It goes back in the list if it still passes every check. If not, the next scan says why.
        try {
          const verdict = await judge(grave.target, await context(state.dev));
          const back = verdict && makeKey('junk', grave.target, verdict.ino);
          if (back) state.items.set(back, { key: back, full: grave.target, path: grave.path, size: verdict.size, days: verdict.days });
        } catch { /* it is safe where it was, and that is what counts */ }
        return { result: 'unburied', score, message: `${grave.path} is back where it was.` };
      });
    },
    async empty(confirm) {
      if (!state.graves.size) return { result: 'nothing', message: 'The graveyard is empty.' };
      if (!confirm) return { result: 'confirm', message: 'This deletes everything listed here for good. There is no undo after this. Click again to do it.' };
      return alone(async () => {
        proven ??= await prove().catch(() => false);
        if (!proven) return { result: 'failed', message: 'The safety test for links failed on this computer, so nothing was deleted.' };
        let freed = 0;
        let count = 0;
        for (const [key, grave] of [...state.graves]) {
          if (!grave.target) continue; // somebody changed its note, so it may not be what we buried
          try {
            await openGraveyard(state.root, state.dev);
            await realFolder(grave.dir, state.dev);
            await fs.writeFile(path.join(grave.dir, 'emptying'), '');
            grave.partial = true;
            freed += Math.min(grave.size, await wipe(path.join(grave.dir, 'item'), grave.dir));
            state.graves.delete(key);
            count++;
            await removeGrave(grave);
          } catch { /* what is left stays in the graveyard */ }
        }
        score.disk += freed;
        const rest = state.graves.size;
        const unknown = [...state.graves.values()].some((grave) => !grave.target);
        return {
          result: rest ? 'failed' : 'emptied', freed, score,
          message: rest ? `Deleted ${count} of ${count + rest}. ${unknown ? `I do not know where the rest came from, so look at it yourself in ${GRAVEYARD}.` : 'The rest could not be deleted and is still in the graveyard.'}` : `The graveyard is empty. You got ${sizeText(freed)} back.`,
        };
      });
    },
  };
}

/** Virus scanners on Windows can hold a folder for a moment, so try a few times. */
async function renamePatiently(from, to) {
  for (let i = 0; ; i++) {
    try { return await fs.rename(from, to); } catch (error) {
      if (process.platform !== 'win32' || i === 4 || !/^(EBUSY|EPERM|EACCES)$/.test(error.code)) throw error;
      await sleep(150);
    }
  }
}

/** Up to five folders where people keep projects. Only checks that they exist. */
function suggestFolders(home, win) {
  const names = ['projects', 'code', 'dev', 'Developer', 'src', 'work', 'repos', 'git', 'github', 'workspace', 'source/repos', 'Sites',
    'Documents/GitHub', 'Documents/projects', 'Desktop', 'Documents'];
  const found = new Map();
  for (const folder of [...names.map((name) => path.join(home, name)), ...(win ? ['D:\\', 'E:\\'] : [])]) {
    try {
      const real = realpathSync.native(folder);
      if (!found.has(real) && !whyNotSearch(real, { home, win })) found.set(real, real);
    } catch { /* does not exist */ }
  }
  return [...found.values()].slice(0, 5);
}

// ---------------------------------------------------------------------------------------------
// 6. Download caches and heavy apps
//
// Caches are cleaned with the tool's own command and nothing else.
// ---------------------------------------------------------------------------------------------

/** Rule S13. Only an address on this computer. */
export const isLocalDocker = (address) => /^(unix|npipe):\/\/./.test(address);

/** "1.2GB" from Docker, in bytes. */
export function parseDockerSize(text) {
  const m = /^([\d.]+)\s*([kKMGT]?)i?B/.exec(String(text ?? '').trim());
  return m ? Number(m[1]) * 1000 ** ' kMGT'.indexOf(m[2] === 'K' ? 'k' : m[2] || ' ') : 0;
}

/** Name of the app a process belongs to. Helpers inside "Some App.app" count as Some App. */
export function appName(p) {
  return cleanName(/^\/(?:.*?\/)?([^/]+)\.app\//.exec(p.cmd)?.[1] ?? p.name);
}

/** An install or build that is running right now, because cleaning a cache under it could break it. */
export function findInstall(snap) {
  for (const p of snap.procs.values()) {
    if (p.mine === false || snap.protected.has(p.pid)) continue;
    const pm = packageManager(p, snap.win);
    const words = pm?.args.filter((arg) => !arg.startsWith('-')) ?? [];
    if (pm?.pm === 'yarn' && !words.length) return 'yarn install'; // plain "yarn" installs
    if (/^(install|i|ci|add|update|up|upgrade|rebuild|dedupe|build)$/.test(words[0] === 'run' ? words[1]?.split(':')[0] : words[0])) return `${pm.pm} ${words.slice(0, 2).join(' ')}`;
    const id = identify(p, snap.win);
    const isPip = (name) => /^pip[\d.]*(\.exe)?$/i.test(name ?? '');
    const pipWords = isPip(id.module || baseName(id.script, snap.win)) ? id.rest : isPip(baseName(p.argv[0], snap.win)) ? p.argv.slice(1) : [];
    if (/^(install|download|wheel)$/.test(pipWords.find((arg) => !arg.startsWith('-')) ?? '')) return 'pip install';
    if (/^docker(-compose|-buildx)?$/i.test(p.name) && p.argv.slice(1).some((arg) => /^(build|bake|--build|pull)$/.test(arg))) return 'docker build';
  }
  return '';
}

/** Runs npm, pip or docker. Fixed words only, never anything from the page or from a project. */
function runTool(tool, args, env = {}) {
  const win = process.platform === 'win32';
  const options = { env: { ...process.env, ...env }, cwd: os.homedir(), timeout: 600000 };
  if (tool === 'npm' && win) {
    const script = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js');
    return existsSync(script) ? run(process.execPath, [script, ...args], options) : Promise.reject(new Error('npm not found'));
  }
  const program = findProgram(tool);
  return program ? run(program, args, options) : Promise.reject(new Error(`${tool} not found`));
}

export function createExtras({ tool = runTool, activity = readActivity, score = { kills: 0, ram: 0, disk: 0 }, env = process.env, win = process.platform === 'win32' } = {}) {
  let known = new Map();
  let busy = false;
  const ask = async (name, args, more) => {
    try {
      const { code, stdout } = await tool(name, args, more);
      return code === 0 ? stdout.trim() : '';
    } catch {
      return '';
    }
  };

  async function folderSize(folder) {
    const info = path.isAbsolute(folder) ? await lstatOrNull(folder).catch(() => null) : null;
    if (!info?.isDirectory()) return 0;
    let size = 0;
    try {
      await crawl(folder, { dev: info.dev, see: (full, name, file) => { if (file.isFile()) size += spaceOf(file); } });
    } catch { /* it is changing right now, so this is a little too low */ }
    return size;
  }

  /** The address Docker would really use, or nothing if any setting points to another computer. */
  async function localDocker() {
    const context = await ask('docker', ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}']);
    const address = env.DOCKER_HOST || context;
    if (!isLocalDocker(address) || (context && !isLocalDocker(context))) return null;
    // Pin the address and the builder, so a change of context in between cannot send this somewhere else.
    return { DOCKER_HOST: address, DOCKER_CONTEXT: '', BUILDX_BUILDER: 'default' };
  }
  async function dockerUse(pinned) {
    const lines = (await ask('docker', ['system', 'df', '--format', '{{json .}}'], pinned)).split('\n');
    const rows = lines.flatMap((line) => { try { return [JSON.parse(line)]; } catch { return []; } });
    if (!rows.length) return null;
    const of = (type) => rows.find((row) => row.Type === type) ?? {};
    const untagged = (await ask('docker', ['image', 'ls', '--filter', 'dangling=true', '--format', '{{.Size}}'], pinned)).split('\n');
    return {
      canGo: parseDockerSize(of('Build Cache').Reclaimable) + untagged.reduce((sum, text) => sum + parseDockerSize(text), 0),
      total: parseDockerSize(of('Build Cache').Size) + parseDockerSize(of('Images').Size),
    };
  }

  const CACHES = {
    npm: {
      name: 'npm downloads',
      after: 'npm downloads packages again when it needs them.',
      folder: async () => { const dir = await ask('npm', ['config', 'get', 'cache']); return dir && path.join(dir, '_cacache'); },
      clean: () => tool('npm', ['cache', 'clean', '--force']),
    },
    pip: {
      name: 'pip downloads',
      after: 'pip downloads packages again when it needs them.',
      program: async () => { for (const name of ['pip3', 'pip']) if (await ask(name, ['cache', 'dir'])) return name; return ''; },
      folder: async () => { const name = await CACHES.pip.program(); return name && ask(name, ['cache', 'dir']); },
      clean: async () => tool(await CACHES.pip.program(), ['cache', 'purge']),
    },
    docker: {
      name: 'Docker build cache and untagged images',
      after: 'Containers, volumes and named images stay.',
      note: win ? "Windows shows this space only after Docker's disk file is compacted." : '',
    },
  };

  async function measureCache(key) {
    if (key === 'docker') {
      const pinned = await localDocker();
      const use = pinned && await dockerUse(pinned);
      return use ? { size: use.canGo, total: use.total, pinned } : null;
    }
    const folder = await CACHES[key].folder();
    return folder ? { size: await folderSize(folder) } : null;
  }

  return {
    async extras() {
      const [snap, ...sizes] = await Promise.all([activity().catch(() => null), ...Object.keys(CACHES).map(measureCache)]);
      known = new Map(Object.keys(CACHES).map((key, i) => [key, sizes[i]]).filter(([, found]) => found && found.size >= MB));
      const apps = new Map();
      for (const p of snap?.procs.values() ?? []) apps.set(appName(p), (apps.get(appName(p)) ?? 0) + p.ram);
      return {
        caches: [...known].map(([key, { size }]) => ({ key, name: CACHES[key].name, size, note: CACHES[key].note ?? '' })),
        apps: [...apps].filter(([, ram]) => ram > 200 * MB).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([name, ram]) => ({ name, ram })),
      };
    },
    async clean(key, confirm) {
      const found = Object.hasOwn(CACHES, key) && known.get(key);
      if (!found) return { status: 404, error: 'That cache is not in the list.' };
      const { name, after, note } = CACHES[key];
      if (!confirm) return { result: 'confirm', message: `This cleans ${name}, ${sizeText(found.size)}. ${after} There is no undo. Click again to do it.` };
      if (busy) return { status: 409, error: 'Wait until the current step is done.' };
      busy = true;
      try {
        let install;
        try { install = findInstall(await activity()); } catch { return { result: 'left', message: 'I could not check whether an install is running, so I left it alone.' }; }
        if (install) return { result: 'left', message: `"${install}" is running. Wait until it is done, then try again.` };
        const before = await measureCache(key);
        if (!before) return { result: 'left', message: `${name} cannot be reached now, so I left it alone.` };
        const results = key === 'docker'
          ? [await tool('docker', ['builder', 'prune', '-f'], before.pinned), await tool('docker', ['image', 'prune', '-f'], before.pinned)]
          : [await CACHES[key].clean()];
        const now = await measureCache(key);
        const freed = Math.max(0, (before.total ?? before.size) - (now?.total ?? now?.size ?? before.total ?? before.size));
        if (now) known.set(key, now);
        score.disk += freed;
        if (results.some((r) => r.code !== 0)) return { result: 'failed', freed, score, message: `The clean command for ${name} gave an error. ${sizeText(freed)} came back.` };
        return { result: 'cleaned', freed, score, message: `Cleaned ${name}. You got ${sizeText(freed)} back.${note ? ` ${note}` : ''}` };
      } catch {
        return { result: 'failed', message: `The clean command for ${name} could not run.` };
      } finally {
        busy = false;
      }
    },
  };
}

// ---------------------------------------------------------------------------------------------
// 7. Demo: fake servers and fake junk. Nothing in here can reach a real process, file or cache.
// ---------------------------------------------------------------------------------------------

const GB = 1024 * MB;
const DEMO = {
  servers: [
    ['hackathon-we-lost', [8000, 8001], 704, 21 * DAY, 'zombie', 'Whatever started it is gone'],
    ['todo-app-final-v2-real', [5173], 388, 4 * DAY, 'zombie', 'Running for over 3 hours, nobody connected'],
    ['uber-for-cats', [3001], 941, 2 * DAY, 'zombie', 'Running for over 3 hours, nobody connected'],
    ['portfolio-2019', [3000], 512, 9 * DAY, 'zombie', 'Whatever started it is gone'],
    ['blog-with-0-posts', [4321], 236, 0.7 * HOUR, 'infected', 'Nobody connected, but it is not old enough to be sure'],
    ['actual-day-job', [8080], 463, 2 * HOUR, 'human', 'Something is connected to it right now'],
  ],
  folder: '/demo/projects',
  junk: [
    ['crypto-dashboard/node_modules', 1.9 * GB, 412], ['learn-rust-again/target', 3.4 * GB, 203], ['next-big-thing/.next', 640 * MB, 96],
    ['ai-wrapper-no-7/node_modules', 1.2 * GB, 61], ['wedding-site/node_modules', 420 * MB, 730],
  ],
  left: [
    ['actual-day-job/node_modules', 'src/index.ts changed today.'],
    ['uber-for-cats/node_modules', 'node is running in this project.'],
    ['old-client/node_modules', 'There is no lockfile, so the same packages could not be installed again.'],
    ['archery-club/target', 'There is no Cargo.toml next to it, so this can be a normal folder.'],
  ],
  caches: [['npm', 'npm downloads', 2.3 * GB], ['pip', 'pip downloads', 610 * MB], ['docker', 'Docker build cache and untagged images', 5.1 * GB]],
  apps: [['Browser with 94 tabs', 6.2 * GB], ['Chat app that is a browser', 1.4 * GB], ['Code editor', 1.1 * GB], ['Music', 380 * MB]],
};

export function createDemoBackend(data = {}) {
  const demo = { ...DEMO, ...data };
  const started = Date.now();
  const score = { kills: 0, ram: 0, disk: 0 };
  const newKey = () => randomBytes(8).toString('hex');
  const dead = new Map();
  const graves = new Map();
  const junk = new Map();
  let folder = '';
  const servers = new Map(demo.servers.map(([name, ports, mb, age, state, why]) => {
    const key = newKey();
    return [key, { key, port: ports[0], ports, name, ram: mb * MB, age: Math.round(age), state, why }];
  }));
  const caches = new Map(demo.caches.map(([key, name, size]) => [key, { key, name, size, note: '' }]));
  const missing = (error) => ({ status: 404, error });

  return {
    demo: true,
    pollMs: 4000,
    async list() {
      const more = Math.round((Date.now() - started) / 1000);
      const list = [...servers.values()].map((s) => ({ ...publicServer(s), age: s.age + more })).sort((a, b) => b.ram - a.ram);
      return { servers: list, graves: publicGraves(dead), score };
    },
    async shoot(key, confirm) {
      const target = servers.get(key);
      if (!target) return missing('That server is not in the list.');
      if (needsConfirm(target.state, confirm)) return askAgain(target);
      servers.delete(key);
      score.kills++;
      score.ram += target.ram;
      dead.set(key, { ...target, revive: true, server: target });
      await sleep(200);
      const free = `${portWords(target.ports)} ${target.ports.length === 1 ? 'is' : 'are'} free.`;
      return { result: 'killed', ram: target.ram, score, message: `${target.name} is dead. ${free}` };
    },
    async revive(key) {
      const grave = dead.get(key);
      if (!grave) return missing('There is nothing to bring back.');
      dead.delete(key);
      await sleep(600);
      servers.set(key, { ...grave.server, age: 0, state: 'infected', why: 'Nobody connected, but it is not old enough to be sure' });
      score.kills--;
      score.ram -= grave.ram;
      return { result: 'revived', score, message: `${grave.name} is back on ${portWords(grave.ports).toLowerCase()}.` };
    },
    async scan() {
      folder = demo.folder;
      junk.clear();
      const buried = [...graves.values()].map((g) => g.path);
      for (const [path, size, days] of demo.junk) {
        const key = newKey();
        if (!buried.includes(path)) junk.set(key, { key, path, size, days });
      }
      return { result: 'started' };
    },
    async cancel() { return { result: 'cancelled' }; },
    async junk() {
      return {
        folder, suggestions: [demo.folder, '/demo/Desktop', '/demo/old laptop'], scanning: false, stopped: false, folders: 214, small: 0, warning: '',
        items: [...junk.values()].sort((a, b) => b.size - a.size), left: folder ? demo.left.map(([path, reason]) => ({ path, reason })) : [],
        leftCount: folder ? demo.left.length : 0, graves: [...graves].map(([key, g]) => ({ key, path: g.path, size: g.size, canUndo: true })), score,
      };
    },
    async bury(key, confirm) {
      const item = junk.get(key);
      if (!item) return missing('That folder is not in the list.');
      if (!confirm) return { result: 'confirm', message: `${item.path}, ${sizeText(item.size)}, project not touched for ${item.days} days. Click again to bury it. You can undo.` };
      junk.delete(key);
      graves.set(newKey(), item);
      score.kills++;
      return { result: 'buried', size: item.size, score, message: `Buried ${item.path}. The space comes back when you empty the graveyard.` };
    },
    async unbury(key) {
      const item = graves.get(key);
      if (!item) return missing('That is not in the graveyard.');
      graves.delete(key);
      junk.set(item.key, item);
      score.kills--;
      return { result: 'unburied', score, message: `${item.path} is back where it was.` };
    },
    async empty(confirm) {
      if (!graves.size) return { result: 'nothing', message: 'The graveyard is empty.' };
      if (!confirm) return { result: 'confirm', message: 'This deletes everything listed here for good. There is no undo after this. Click again to do it.' };
      const freed = [...graves.values()].reduce((sum, g) => sum + g.size, 0);
      graves.clear();
      score.disk += freed;
      return { result: 'emptied', freed, score, message: `The graveyard is empty. You got ${sizeText(freed)} back.` };
    },
    async extras() { return { caches: [...caches.values()], apps: demo.apps.map(([name, ram]) => ({ name, ram })) }; },
    async clean(key, confirm) {
      const cache = caches.get(key);
      if (!cache) return missing('That cache is not in the list.');
      if (!confirm) return { result: 'confirm', message: `This cleans ${cache.name}, ${sizeText(cache.size)}. There is no undo. Click again to do it.` };
      caches.delete(key);
      score.disk += cache.size;
      return { result: 'cleaned', freed: cache.size, score, message: `Cleaned ${cache.name}. You got ${sizeText(cache.size)} back.` };
    },
  };
}

// ---------------------------------------------------------------------------------------------
// 8. Local server
// ---------------------------------------------------------------------------------------------

const MAX_BODY = 16 * 1024; // enough for the longest folder path

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        req.pause();
        reject(Object.assign(new Error('Too big.'), { status: 413 }));
      } else chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const PAGE_KEY = /^[0-9a-f]{16}$/;
const hasKey = (body) => typeof body.key === 'string' && PAGE_KEY.test(body.key);
const always = () => true;

/** Every route. "ok" checks the body before anything runs. */
const ROUTES = {
  'GET /api/list': { run: async (tool) => ({ ...(await tool.list()), demo: tool.demo, pollMs: tool.pollMs }) },
  'GET /api/junk': { run: (tool) => tool.junk() },
  'GET /api/extras': { run: (tool) => tool.extras() },
  'POST /api/shoot': { ok: hasKey, run: (tool, body) => tool.shoot(body.key, ['human', 'infected'].includes(body.confirm) ? body.confirm : '') },
  'POST /api/revive': { ok: hasKey, run: (tool, body) => tool.revive(body.key) },
  'POST /api/scan': {
    ok: (body) => body.cancel === true || typeof body.folder === 'string',
    run: (tool, body) => (body.cancel === true ? tool.cancel() : tool.scan(body.folder)),
  },
  'POST /api/bury': { ok: hasKey, run: (tool, body) => tool.bury(body.key, body.confirm === true) },
  'POST /api/unbury': { ok: hasKey, run: (tool, body) => tool.unbury(body.key) },
  'POST /api/empty': { ok: always, run: (tool, body) => tool.empty(body.confirm === true) },
  'POST /api/clean': { ok: (body) => ['npm', 'pip', 'docker'].includes(body.key), run: (tool, body) => tool.clean(body.key, body.confirm === true) },
};

export function createApp(backend, token = randomBytes(24).toString('hex')) {
  const sameToken = (given) => {
    const [a, b] = [given, token].map((value) => createHash('sha256').update(String(value ?? '')).digest());
    return timingSafeEqual(a, b);
  };

  async function handle(req, res) {
    const reply = (status, body, type = 'application/json; charset=utf-8', headers = {}) => {
      res.writeHead(status, {
        'Content-Type': type,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer', // the token is in the address, so never pass it to other pages
        'Cross-Origin-Resource-Policy': 'same-origin',
        ...headers,
      });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };
    const refuse = (status, error) => reply(status, { error });

    const host = `127.0.0.1:${req.socket.address().port}`;
    if (req.headers.host !== host) return refuse(403, 'Wrong host.');
    if (req.headers.origin !== undefined && req.headers.origin !== `http://${host}`) return refuse(403, 'Wrong origin.');

    const url = new URL(req.url, `http://${host}`);
    if (req.method === 'GET' && url.pathname === '/') {
      if (!sameToken(url.searchParams.get('t'))) return refuse(403, 'Open the link from your terminal.');
      const nonce = randomBytes(16).toString('base64');
      return reply(200, renderPage(nonce), 'text/html; charset=utf-8', {
        'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; `
          + "img-src data: blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      });
    }

    // Other websites cannot set this header without asking first, and this server never says yes.
    if (!sameToken(req.headers['x-token'])) return refuse(403, 'Wrong token.');
    const name = `${req.method} ${url.pathname}`;
    const route = Object.hasOwn(ROUTES, name) ? ROUTES[name] : null;
    if (!route) return refuse(404, 'Not found.');
    let body = {};
    if (req.method === 'POST') {
      if (!/^application\/json\b/.test(req.headers['content-type'] ?? '')) return refuse(415, 'Send JSON.');
      const text = await readBody(req);
      try { body = JSON.parse(text); } catch { return refuse(400, 'That is not valid JSON.'); }
      if (!body || typeof body !== 'object' || Array.isArray(body) || !route.ok(body)) return refuse(400, 'That is not a valid request.');
    }
    const { status = 200, ...answer } = await route.run(backend, body);
    return reply(status, answer);
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((error) => {
      if (res.headersSent) return res.destroy();
      const known = error instanceof Problem || error.status;
      res.writeHead(error.status ?? 500, { 'Content-Type': 'application/json; charset=utf-8', Connection: 'close' });
      res.end(JSON.stringify({ error: known ? error.message : 'Something went wrong. Try again.' }));
    });
  });
  return { server, token };
}

// ---------------------------------------------------------------------------------------------
// 9. Page
// ---------------------------------------------------------------------------------------------

function renderPage(nonce) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>kill -9mm</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 8 8' shape-rendering='crispEdges'%3E%3Cpath fill='%2314162a' d='M0 0h8v8H0z'/%3E%3Cpath fill='%23bff0a8' d='M1 1h6v6H1z'/%3E%3Cpath fill='%23fff' d='M2 2h2v2H2zM5 2h1v2H5z'/%3E%3Cpath fill='%23a8324a' d='M2 5h4v1H2z'/%3E%3C/svg%3E">
<style nonce="${nonce}">${CSS}</style>
</head>
<body>
${BODY}
<script nonce="${nonce}">(${game.toString()})();</script>
</body>
</html>`;
}

const BODY = String.raw`
<div id="game">
  <div id="stage">
    <canvas id="world" aria-hidden="true"></canvas>
    <header>
      <h1 class="px" id="title"></h1>
      <span id="demo" hidden>demo, nothing is real</span>
      <nav aria-label="Places">
        <button type="button" data-scene="servers">Servers</button>
        <button type="button" data-scene="junk">Junk</button>
        <button type="button" data-scene="caches">Caches</button>
      </nav>
      <button type="button" id="score" hidden></button>
      <button type="button" id="sound" aria-pressed="true"></button>
    </header>
    <section id="goal" aria-label="What you can win back">
      <p class="px" id="goal-size"></p>
      <div id="meter" aria-hidden="true"></div>
      <p id="goal-text"></p>
      <button type="button" id="other" class="quiet" hidden>Other folder</button>
    </section>
    <div id="targets"></div>
    <form id="setup" hidden>
      <h2 class="px" id="setup-title"></h2>
      <p>Finds old node_modules and build caches in your projects. Only things your tools can make again.</p>
      <div id="suggestions"></div>
      <label for="folder" id="folder-label">Folder with your projects</label>
      <div class="field">
        <input id="folder" type="text" autocomplete="off" spellcheck="false">
        <button type="submit" id="scan">Scan</button>
      </div>
      <p id="scan-news" role="alert"></p>
    </form>
    <footer>
      <div id="words">
        <div id="text">
          <p id="news" role="status">Looking for dev servers.</p>
          <p id="info" aria-hidden="true" hidden><b></b><span></span></p>
        </div>
        <button type="button" id="again" class="quiet" hidden></button>
      </div>
      <div id="actions">
        <button type="button" id="empty" class="quiet" hidden></button>
        <button type="button" id="all" hidden></button>
        <button type="button" id="open-list" class="quiet" aria-expanded="false" aria-controls="list">List</button>
      </div>
    </footer>
  </div>
  <aside id="list" aria-labelledby="list-title" hidden>
    <div class="top">
      <h2 id="list-title" tabindex="-1">Servers</h2>
      <button type="button" id="close-list" class="quiet">Close</button>
    </div>
    <div id="rows"></div>
  </aside>
</div>
<dialog id="card" aria-label="Score card">
  <canvas id="card-image" width="1200" height="675" role="img"></canvas>
  <div class="field">
    <button type="button" id="save-card">Save score card</button>
    <button type="button" id="close-card" class="quiet">Close</button>
  </div>
</dialog>
`;

const CSS = String.raw`
:root {
  --night: #14162a; --ink: #0c0d1a; --panel: #1b1d36; --line: #3a3e63; --text: #eceaf4; --soft: #b7b4d3; --light: #f3efe2;
  --green: #bff0a8; --yellow: #ffd35c; --purple: #c7a4ff; --red: #ff8a8a;
  --dot: 3px; --notch: 4px;
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
html, body { height: 100%; }
body { margin: 0; background: var(--night); color: var(--text); font: 15px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", monospace; }
h1, h2, h3, p, ul { margin: 0; padding: 0; font-size: inherit; }
ul { list-style: none; }
a { color: var(--text); text-underline-offset: 3px; }
.px svg { display: block; height: calc(9 * var(--dot)); fill: currentColor; }
.px > span, .hide { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }

/* Corners are cut like pixels, so nothing here needs a rounded border. */
button, input, #setup, #demo {
  clip-path: polygon(0 var(--notch), var(--notch) var(--notch), var(--notch) 0, calc(100% - var(--notch)) 0, calc(100% - var(--notch)) var(--notch), 100% var(--notch),
    100% calc(100% - var(--notch)), calc(100% - var(--notch)) calc(100% - var(--notch)), calc(100% - var(--notch)) 100%, var(--notch) 100%, var(--notch) calc(100% - var(--notch)), 0 calc(100% - var(--notch)));
}
button { min-height: 44px; padding: 0 18px; border: 0; border-radius: 0; background: var(--light); color: var(--night); font: inherit; font-weight: 700; white-space: nowrap; cursor: pointer; }
button:hover { background: #fff; }
button.quiet { background: #2b2e4f; color: var(--text); }
button.quiet:hover { background: #3a3e68; }
button.armed, button.quiet.armed { background: var(--yellow); color: var(--night); }
button[aria-disabled=true], button:disabled { opacity: .5; cursor: default; }
button:active { translate: 0 2px; }
:focus-visible { outline: 3px solid var(--yellow); outline-offset: -3px; }
button:focus-visible { outline-color: #b0520e; }
button.quiet:focus-visible { outline-color: var(--yellow); }

#game { display: flex; height: 100dvh; min-height: 540px; }
#stage { position: relative; container: stage / inline-size; flex: 1; min-width: 0; overflow: hidden; user-select: none; -webkit-user-select: none;
  cursor: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='32' height='32' shape-rendering='crispEdges'%3E%3Cpath fill='%230c0d1a' d='M13 1h6v10h-6zM13 21h6v10h-6zM1 13h10v6H1zM21 13h10v6H21z'/%3E%3Cpath fill='%23f3efe2' d='M15 3h2v6h-2zM15 23h2v6h-2zM3 15h6v2H3zM23 15h6v2h-6z'/%3E%3C/svg%3E") 16 16, crosshair; }
#world { position: absolute; inset: 0; width: 100%; height: 100%; image-rendering: pixelated; }

header { position: absolute; z-index: 3; top: 0; left: 0; right: 0; display: flex; align-items: center; gap: 14px; padding: 20px 24px; pointer-events: none; }
header > * { pointer-events: auto; }
#title { color: var(--light); }
#demo { padding: 2px 10px; background: var(--purple); color: var(--night); font-size: 13px; }
nav { position: absolute; left: 50%; transform: translateX(-50%); display: flex; gap: 4px; }
nav button { background: none; color: var(--soft); }
nav button:hover { background: rgba(12, 13, 26, .5); color: var(--text); }
nav button[aria-pressed=true] { background: var(--light); color: var(--night); }
#score { margin-left: auto; background: none; color: var(--light); font-weight: 600; }
#score b { color: var(--green); }
#score:hover { background: rgba(12, 13, 26, .5); }
#score.shine { background: var(--green); color: var(--night); }
#score.shine b { color: inherit; }
#sound { margin-left: auto; width: 44px; padding: 0; background: none; color: var(--light); }
#score:not([hidden]) + #sound { margin-left: 0; }
#sound:hover { background: rgba(12, 13, 26, .5); }
#sound svg { display: block; width: 24px; height: 24px; margin: auto; fill: currentColor; }

#goal { position: absolute; z-index: 1; top: 96px; left: 0; right: 0; display: grid; justify-items: center; gap: 10px; padding: 0 20px; text-align: center; pointer-events: none; }
#goal-size { --dot: 6px; color: var(--light); }
#meter { display: flex; gap: 4px; width: min(420px, 100%); height: 12px; }
#meter i { flex: 1 1 0; min-width: 4px; background: var(--c); transition: flex-grow .35s steps(6); }
#goal-text { max-width: 60ch; text-shadow: 0 2px 0 var(--night); }
#other { min-height: 36px; font-size: 14px; pointer-events: auto; }

#targets { position: absolute; inset: 0; z-index: 2; pointer-events: none; }
.target { position: absolute; left: 0; top: 0; min-height: 0; padding: 0; background: none; clip-path: none; pointer-events: auto; opacity: 0; font-weight: 600; white-space: normal;
  cursor: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='32' height='32' shape-rendering='crispEdges'%3E%3Cpath fill='%230c0d1a' d='M1 1h12v6H7v6H1zM19 1h12v12h-6V7h-6zM1 19h6v6h6v6H1zM25 19h6v12H19v-6h6zM13 13h6v6h-6z'/%3E%3Cpath fill='%23ff5a5a' d='M3 3h8v2H5v6H3zM21 3h8v8h-2V5h-6zM3 21h2v6h6v2H3zM27 21h2v8h-8v-2h6zM15 15h2v2h-2z'/%3E%3C/svg%3E") 16 16, crosshair; }
.target.here { opacity: 1; }
.target:hover, .target:active { background: none; translate: none; }
.target:focus-visible { outline-color: var(--yellow); outline-offset: 2px; }
.tag { position: absolute; left: 50%; bottom: 0; display: block; width: max-content; max-width: var(--room); padding: 1px 6px; transform: translateX(-50%); color: var(--text); font-size: 14px; line-height: 19px; text-align: center; }
.back .tag { top: 0; bottom: auto; background: rgba(12, 13, 26, .72); }
.tag b, .tag span { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.tag b { font-weight: 600; }
.tag span { color: var(--c); font-weight: 700; }
.armed.target { background: none; }
.armed .tag { background: var(--yellow); color: var(--night); }
.armed .tag span { color: inherit; }

#setup { position: absolute; z-index: 3; left: 50%; top: 46%; width: min(560px, calc(100% - 32px)); padding: 30px 32px 32px; transform: translate(-50%, -50%); background: var(--panel); --notch: 8px; cursor: default; }
#setup button, #setup input { --notch: 4px; }
#setup-title { margin-bottom: 14px; color: var(--light); }
#setup p { color: var(--soft); }
#suggestions { display: grid; gap: 8px; margin: 20px 0; }
#suggestions:empty { margin: 0; }
#suggestions button { display: flex; justify-content: space-between; gap: 14px; width: 100%; line-height: 44px; }
#suggestions span { overflow: hidden; text-overflow: ellipsis; }
#suggestions i { color: var(--green); font-style: normal; }
label { display: block; margin: 20px 0 6px; }
.field { display: flex; gap: 8px; }
input { flex: 1; min-width: 0; min-height: 44px; padding: 0 14px; border: 0; border-radius: 0; background: var(--ink); color: var(--text); font: inherit; user-select: text; -webkit-user-select: text; }
#scan-news { margin-top: 12px; }
#scan-news:empty { display: none; }
#setup #scan-news { color: var(--red); }

footer { position: absolute; z-index: 4; left: 0; right: 0; bottom: 0; display: flex; align-items: center; gap: 24px; min-height: 92px; max-height: 50dvh; padding: 16px 24px; background: var(--night); border-top: 4px solid #2b2e4f; cursor: default; }
#words { flex: 1; min-width: 0; display: flex; align-items: center; gap: 12px; }
#text { flex: 1; min-width: 0; max-height: 40dvh; overflow: auto; font-size: 16px; }
#news { max-width: 100ch; overflow-wrap: anywhere; }
#news.bad { color: var(--red); }
#info b, #info span { display: block; overflow: hidden; text-overflow: ellipsis; }
#info b { color: var(--c); white-space: nowrap; }
#info span { color: var(--soft); }
/* The buttons keep their place when the text above gets longer, so a second click cannot miss. */
#actions { display: flex; align-self: flex-end; gap: 8px; margin-bottom: 8px; }
#all { min-width: 184px; }

#list { display: flex; flex-direction: column; width: 440px; background: var(--panel); }
.top { display: flex; align-items: center; justify-content: space-between; padding: 18px 24px; }
#list h2 { font-size: 20px; outline: none; }
#rows { flex: 1; overflow: auto; overscroll-behavior: contain; padding: 0 24px 32px; }
#rows h3 { margin: 34px 0 2px; color: var(--soft); font-size: 15px; }
#rows h3:first-child { margin-top: 6px; }
#rows > p { color: var(--soft); }
#rows li { display: grid; grid-template-columns: minmax(0, 1fr) auto 84px; align-items: center; gap: 2px 16px; padding: 14px 0; border-bottom: 2px solid #2b2e4f; }
#rows li:last-child { border: 0; }
#rows .name { overflow: hidden; font-weight: 700; text-overflow: ellipsis; white-space: nowrap; }
#rows .name::before { content: ""; display: inline-block; width: 10px; height: 10px; margin-right: 9px; background: var(--c); }
#rows .why { grid-column: 1 / -1; color: var(--soft); font-size: 14px; overflow-wrap: anywhere; }
#rows .num { font-variant-numeric: tabular-nums; white-space: nowrap; }
#rows button { min-height: 38px; padding: 0 8px; font-size: 14px; white-space: normal; line-height: 1.2; }
#rows .apps li { grid-template-columns: minmax(0, 1fr) auto; padding: 8px 0; }
#rows .apps .name::before { content: none; }
#rows .left li { display: block; padding: 10px 0; overflow-wrap: anywhere; }
#rows .left .why { display: block; }
summary { margin-top: 26px; padding: 6px 0; font-weight: 700; cursor: pointer; }

dialog { width: min(760px, calc(100% - 32px)); padding: 16px; border: 0; background: var(--panel); color: var(--text); }
dialog::backdrop { background: rgba(12, 13, 26, .8); }
#card-image { display: block; width: 100%; margin-bottom: 14px; }
.stopped #world { filter: grayscale(1) brightness(.55); }

.zombie { --c: var(--green); } .infected { --c: var(--yellow); } .human { --c: var(--light); } .junk { --c: var(--purple); } .grave { --c: #a5a3c4; }
.npm { --c: #ff8f8f; } .pip { --c: #8fbcff; } .docker { --c: #6fdcec; } .won { --c: var(--light); }

@container stage (max-width: 1000px) { #score .more { display: none; } nav { position: static; margin-left: 8px; transform: none; } #demo { font-size: 0; } #demo::before { content: "demo"; font-size: 13px; } }
@media (max-width: 899px) {
  #list { position: fixed; z-index: 9; inset: auto 0 0; width: auto; height: 78dvh; border-top: 4px solid #2b2e4f; }
  footer { flex-direction: column; align-items: stretch; gap: 12px; padding: 12px 16px 16px; }
  #words { flex: none; height: 66px; align-items: flex-start; }
  #text { max-height: 100%; font-size: 14.5px; }
  #again { padding: 0 12px; }
  #actions { align-self: stretch; min-height: 44px; margin: 0; }
  #actions button { flex: 1 1 auto; min-width: 0; padding: 0 10px; }
  .top, #rows { padding-left: 16px; padding-right: 16px; }
}
@media (max-width: 700px) {
  header { flex-wrap: wrap; gap: 8px; padding: 12px 16px; }
  nav { order: 5; width: 100%; margin: 0; }
  nav button { flex: 1; padding: 0 6px; background: rgba(12, 13, 26, .5); }
  #score { padding: 0 8px; }
  #goal { top: 128px; gap: 8px; }
  #goal-size { --dot: 5px; }
  .tag { font-size: 13px; line-height: 17px; padding: 1px 3px; }
  #setup { top: 50%; padding: 22px 20px; }
}
@media (max-width: 360px) { #title { --dot: 2px; } header { gap: 6px; padding: 12px; } nav button { font-size: 14px; } }
@media (max-height: 720px) { #goal { top: 80px; gap: 6px; } #goal-size { --dot: 4px; } header { padding-top: 12px; } }
@media (max-height: 720px) and (max-width: 700px) { #goal { top: 116px; } }
@media (prefers-reduced-motion: reduce) { button:active { translate: none; } #meter i { transition: none; } }
`;

/** Runs in the browser. It is written as a normal function so it can be read and checked like one. */
/* global document, window, location, AudioContext, matchMedia, requestAnimationFrame */
function game() {
  const $ = (id) => document.getElementById(id);
  const token = new URLSearchParams(location.search).get('t');
  const calm = matchMedia('(prefers-reduced-motion: reduce)');

  let scene = 'servers'; // or 'junk' or 'caches'
  let servers = [];
  let dead = []; // servers that were shot in this run
  let junk = { items: [], left: [], graves: [], suggestions: [], folder: '' };
  let extras = null;
  let score = { kills: 0, ram: 0, disk: 0 };
  const won = { junk: 0, caches: 0 };
  let demo = false;
  let pollMs = 4000;
  let timer = 0;
  let loaded = false;
  let stopped = false;
  const busy = new Set(); // keys with a request on the way

  // --- small helpers

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function button(text, label, onClick, className) {
    const node = el('button', className, text);
    node.type = 'button';
    if (label) node.setAttribute('aria-label', label);
    node.addEventListener('click', onClick);
    return node;
  }
  const plural = (n, one, many) => n + ' ' + (n === 1 ? one : many);
  function size(bytes) {
    const mb = bytes / 1048576;
    if (mb < 1000) return Math.round(mb) + ' MB';
    return (mb / 1024).toFixed(1) + ' GB';
  }
  function age(seconds) {
    if (seconds < 60) return seconds + ' sec';
    if (seconds < 3600) return Math.floor(seconds / 60) + ' min';
    if (seconds < 172800) return plural(Math.floor(seconds / 3600), 'hour', 'hours');
    return Math.floor(seconds / 86400) + ' days';
  }
  const sum = (list, field) => list.reduce((total, item) => total + item[field], 0);
  const zombies = () => servers.filter((s) => s.state === 'zombie');
  const wait = (ms) => new Promise((done) => setTimeout(done, ms));
  const portsOf = (item) => (item.ports.length === 1 ? 'port ' : 'ports ') + item.ports.join(', ');
  function hash(text) {
    let h = 7;
    for (const letter of text) h = (h * 31 + letter.charCodeAt(0)) >>> 0;
    return h;
  }

  // --- a small pixel font, drawn for this game. Two hex digits are one row of eight dots, from top to bottom.

  const LETTERS = {
      a: '0000780c7ccc7c', b: 'c0c0f8ccccccf8', c: '00007cc0c0c07c', d: '0c0c7ccccccc7c', e: '000078ccfcc07c', f: '3860f06060606', g:
    '00007ccccccc7c0c78', h: 'c0c0f8cccccccc', i: 'c000c0c0c0c0c', j: '3000303030303030e', k: 'c0c0d8f0e0f0d8', l: 'c0c0c0c0c0c0c', m:
    '0000fedbdbdbdb', n: '0000f8cccccccc', o: '000078cccccc78', p: '0000f8ccccccf8c0c', q: '00007ccccccc7c0c0c', r: '0000f8e0c0c0c', s:
    '00007cc0780cf8', t: '6060f060606038', u: '0000cccccccc7c', v: '0000cccccc783', w: '0000dbdbdbdb7e', x: '0000cc783078cc', y: '0000cccccccc7c0c78',
    z: '0000fc183060fc', G: '7cc0c0dccccc7c', B: 'f8ccccf8ccccf8', M: 'c3e7ffdbc3c3c3', R: 'f8ccccf8f0d8cc', A: '78ccccfccccccc', 0: '78cccccccccc78',
    1: '60e060606060f', 2: '78cc0c183060fc', 3: '78cc0c380ccc78', 4: '183878d8fc1818', 5: 'fcc0f80c0ccc78', 6: '78c0c0f8cccc78', 7: 'fc0c183030606',
    8: '78cccc78cccc78', 9: '78cccc7c0c0c78', '-': '000000f8', '+': '00003030fc303', '.': '000000000000c', ',': '00000000000060c', ':':
    '0000c0000000c', '!': 'c0c0c0c0c000c', '?': '78cc0c1830003', '_': '00000000000000fc', "'": 'c0c'
  };
  const rowsOf = (letter) => (LETTERS[letter] || LETTERS['?']).padEnd(18, '0').match(/../g).map((pair) => parseInt(pair, 16));
  /** Every horizontal run of dots in a text: x, y, length. */
  function dots(text) {
    const runs = [];
    let x = 0;
    for (const letter of text) {
      if (letter === ' ') { x += 4; continue; }
      let wide = 0;
      rowsOf(letter).forEach((row, y) => {
        for (let i = 0; i < 8; i++) {
          if (!(row & (128 >> i))) continue;
          let n = 1;
          while (i + n < 8 && row & (128 >> (i + n))) n++;
          runs.push([x + i, y, n]);
          i += n;
          wide = Math.max(wide, i);
        }
      });
      x += wide + 1;
    }
    return { runs, width: Math.max(1, x - 1) };
  }
  /** Shows a text in the pixel font. Screen readers get the normal text. */
  function writeDots(node, text) {
    if (node.dataset.text === text) return;
    node.dataset.text = text;
    const { runs, width } = dots(text);
    const space = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(space, 'svg');
    const shape = document.createElementNS(space, 'path');
    svg.setAttribute('viewBox', '0 0 ' + width + ' 9');
    svg.setAttribute('shape-rendering', 'crispEdges');
    svg.setAttribute('aria-hidden', 'true');
    svg.style.width = 'calc(' + width + ' * var(--dot))';
    shape.setAttribute('d', runs.map(([x, y, n]) => 'M' + x + ' ' + y + 'h' + n + 'v1h-' + n + 'z').join(''));
    svg.append(shape);
    node.replaceChildren(el('span', '', text), svg);
  }
  function paintDots(c, text, x, y, dot, color, edge) {
    const { runs } = dots(text);
    if (edge) {
      c.fillStyle = edge;
      for (const [dx, dy, n] of runs) c.fillRect(x + (dx - 1) * dot, y + (dy - 1) * dot, (n + 2) * dot, 3 * dot);
    }
    c.fillStyle = color;
    for (const [dx, dy, n] of runs) c.fillRect(x + dx * dot, y + dy * dot, n * dot, dot);
  }

  // --- talking to the tool

  async function api(path, body) {
    const options = { headers: { 'x-token': token } };
    if (body) {
      options.method = 'POST';
      options.headers['content-type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
    const response = await fetch(path, options);
    const answer = await response.json();
    if (!response.ok) throw Object.assign(new Error(answer.error), { told: true });
    if (answer.score) score = answer.score;
    return answer;
  }
  /** Shows a problem from the tool, or notices that the tool is gone. */
  function trouble(error) {
    if (error.told) say(error.message, { bad: true });
    else stop();
  }

  // --- the bar at the bottom: what just happened, or what you are pointing at

  let undo = null;
  let newsUntil = 0;
  function say(text, { bad = false, label = '', run = null } = {}) {
    $('news').textContent = text;
    $('news').classList.toggle('bad', bad);
    undo = run;
    $('again').hidden = !run;
    $('again').textContent = label;
    newsUntil = performance.now() + 1600;
    showInfo();
    setTimeout(showInfo, 1650);
  }
  function showInfo() {
    const a = actors.get(hover);
    const show = Boolean(a) && armed.id !== hover && !busy.has(hover) && performance.now() > newsUntil && !stopped;
    $('info').hidden = !show;
    $('news').classList.toggle('hide', show);
    if (!show) return;
    $('info').className = a.kind;
    $('info').firstChild.textContent = a.full;
    $('info').lastChild.textContent = a.why;
  }
  $('again').addEventListener('click', () => { if (undo) undo(); });

  // --- the second click, and guards against clicks that were not meant

  let armed = { id: '', timer: 0 };
  let armedAt = -1000;
  let movedAt = -1000;
  let places = new Map();
  let pressed = null;
  let focusedAt = -1000; // when we last moved the keyboard focus to something else
  function disarm() {
    clearTimeout(armed.timer);
    armed = { id: '', timer: 0 };
  }
  function arm(id, seconds) {
    disarm();
    armed = { id, timer: setTimeout(() => { disarm(); render(); }, seconds * 1000) };
    armedAt = performance.now();
    play('aim');
  }
  /** Remembers when buttons in the list moved, because then a fast second click would hit the wrong one. */
  function settle() {
    const now = new Map([...$('rows').querySelectorAll('button')].map((node) => [node.dataset.id, node.getBoundingClientRect().top + $('rows').scrollTop]));
    if ([...now].some(([id, top]) => places.has(id) && Math.abs(places.get(id) - top) > 3)) movedAt = performance.now();
    places = now;
  }
  document.addEventListener('keydown', (event) => {
    if (event.repeat && event.key === 'Enter') event.preventDefault(); // holding the key down is not a second click
  }, true);
  document.addEventListener('click', (event) => {
    const now = performance.now();
    // A double-click is one click. The second click has to be a decision.
    // With the keyboard (detail 0) the focus stays on the same button, so moving does not matter there.
    // Its second half must not land on another button either, when the first half made things move.
    const before = pressed;
    pressed = event.target.closest('button') || stage;
    const tooFast = now - armedAt < 350 || (event.detail > 1 && pressed !== before) || (event.detail === 0 && now - focusedAt < 350) || (event.detail > 0 && now - movedAt < 350 && event.target.closest('#rows button'));
    if (!tooFast) return;
    event.stopImmediatePropagation();
    event.preventDefault();
  }, true);

  // --- sound, made on the spot. Nothing is created before the first click.

  let audio = null;
  let soundOn = true;
  function noise(length, frequency, volume, delay) {
    const at = audio.currentTime + (delay || 0);
    const buffer = audio.createBuffer(1, audio.sampleRate * length, audio.sampleRate);
    const data = buffer.getChannelData(0);
    for (let i = 0; i < data.length; i++) data[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / data.length, 3);
    const source = audio.createBufferSource();
    const filter = audio.createBiquadFilter();
    const gain = audio.createGain();
    source.buffer = buffer;
    filter.type = 'lowpass';
    filter.frequency.setValueAtTime(frequency, at);
    filter.frequency.exponentialRampToValueAtTime(200, at + length);
    gain.gain.value = volume;
    source.connect(filter).connect(gain).connect(audio.destination);
    source.start(at);
  }
  function tone(type, from, to, length, volume, delay) {
    const at = audio.currentTime + (delay || 0);
    const wave = audio.createOscillator();
    const gain = audio.createGain();
    wave.type = type;
    wave.frequency.setValueAtTime(from, at);
    wave.frequency.exponentialRampToValueAtTime(to, at + length);
    gain.gain.setValueAtTime(volume, at);
    gain.gain.exponentialRampToValueAtTime(0.001, at + length);
    wave.connect(gain).connect(audio.destination);
    wave.start(at);
    wave.stop(at + length);
  }
  const SOUNDS = {
    shot() { noise(0.34, 7000, 0.7); tone('sine', 170, 38, 0.2, 0.7); tone('triangle', 3400, 2900, 0.07, 0.05, 0.3); },
    aim() { noise(0.04, 5000, 0.3); noise(0.05, 3500, 0.35, 0.11); },
    fall() { tone('square', 220, 55, 0.28, 0.05); noise(0.16, 900, 0.35, 0.12); },
    dig() { noise(0.14, 1400, 0.5); noise(0.16, 1100, 0.5, 0.17); tone('sine', 90, 50, 0.2, 0.4, 0.34); },
    splat() { noise(0.22, 1700, 0.6); tone('sine', 420, 70, 0.22, 0.35); },
    bomb() { tone('sine', 1500, 260, 0.55, 0.12); noise(1.1, 2600, 1, 0.55); tone('sine', 95, 24, 0.9, 0.9, 0.55); },
    back() { tone('square', 160, 420, 0.3, 0.06); },
    free() { [523, 659, 784, 1047].forEach((f, i) => tone('square', f, f, 0.12, 0.05, i * 0.09)); },
    tick() { tone('square', 520, 520, 0.03, 0.03); },
  };
  function play(what) {
    if (!soundOn) return;
    try {
      audio = audio || new AudioContext();
      if (audio.state === 'suspended') audio.resume();
      SOUNDS[what]();
    } catch { /* no sound is fine */ }
  }

  // --- pixel art. A sprite is a list of blocks: x, y, width, height, color.

  const INK = '#0c0d1a';
  const COLOR = { zombie: '#bff0a8', infected: '#ffd35c', human: '#f3efe2', junk: '#c7a4ff', grave: '#a5a3c4', npm: '#ff8f8f', pip: '#8fbcff', docker: '#6fdcec' };
  const CLOTHES = [['#a34e6b', '#7d3a52'], ['#5a6fb0', '#43548a'], ['#8a5a44', '#694433'], ['#4f8a86', '#3b6a67'], ['#7a5ba6', '#5d4480']];

  function zombie(step, look) {
    const [skin, shade, dark] = ['#bff0a8', '#8cc77a', '#5f8f58'];
    const [shirt, shirtDark] = CLOTHES[(look + Math.floor(look / 5)) % 5];
    const r = step ? 1 : 0;
    const hats = [
      [[10, 1, 9, 2, '#3f5f3c'], [9, 2, 3, 2, '#3f5f3c'], [13, 0, 6, 3, '#ff9db5'], [14, 1, 1, 1, '#d9668a'], [17, 1, 1, 1, '#d9668a']],
      [[9, 1, 11, 3, '#3f5f3c'], [8, 0, 12, 1, '#e0475b'], [7, 5, 2, 5, '#e0475b'], [19, 5, 3, 5, '#e0475b'], [20, 6, 1, 3, '#a8324a']],
      [[9, -1, 11, 4, '#5a6fb0'], [8, 3, 13, 1, '#43548a'], [13, -2, 3, 1, '#f3efe2']],
      [[9, 0, 4, 3, '#3f5f3c'], [14, 1, 6, 2, '#3f5f3c'], [11, -1, 1, 1, '#3f5f3c'], [17, 0, 2, 1, '#3f5f3c']],
      [[9, 0, 11, 3, '#e0a13a'], [18, 2, 5, 1, '#b57b22'], [12, 0, 1, 3, '#b57b22']],
    ];
    const legs = step
      ? [[11, 23, 3, 4, '#3b4270'], [9, 27, 5, 2, '#22253f'], [16, 23, 3, 5, '#2f355c'], [15, 28, 5, 1, '#22253f']]
      : [[10, 23, 3, 5, '#3b4270'], [8, 28, 5, 1, '#22253f'], [16, 23, 3, 4, '#2f355c'], [15, 27, 5, 2, '#22253f']];
    return [
      ...legs,
      [13, 12, 4, 2, dark],
      [4, 18 - r, 7, 2, shade], [3, 17 - r, 1, 1, shade], [3, 20 - r, 1, 1, shade],
      [10, 13, 10, 10, shirt], [17, 13, 3, 10, shirtDark], [10, 23, 2, 1, shirt], [14, 23, 1, 1, shirt], [18, 23, 2, 1, shirtDark],
      [13, 17, 2, 2, shade], [16, 20, 2, 1, shade], [12, 13, 5, 1, shirtDark],
      [8, 14 + r, 4, 4, shirt], [3, 14 + r, 6, 3, skin], [3, 16 + r, 6, 1, shade], [1, 13 + r, 2, 1, skin], [0, 15 + r, 3, 1, skin], [1, 17 + r, 2, 1, skin],
      [8, 3, 12, 9, skin], [9, 12, 9, 1, shade], [18, 4, 2, 8, shade], [15, 10, 3, 1, shade],
      [9, 5, 4, 4, '#ffffff'], [9, 6, 2, 2, INK], [15, 6, 3, 3, '#ffffff'], [15, 7, 1, 1, INK], [10, 9, 2, 1, dark],
      [8, 10, 6, 2, '#7a2338'], [9, 10, 1, 1, '#ffffff'], [12, 11, 1, 1, '#ffffff'],
      ...hats[look % 5],
    ];
  }
  /** Not sure yet: ill, but still standing there with a thermometer. */
  function sick(step, look) {
    const [skin, shade] = ['#ffd35c', '#d19f2c'];
    const [shirt, shirtDark] = CLOTHES[(look + 2) % 5];
    const r = step ? 1 : 0;
    return [
      [10, 23, 3, 5, '#3b4270'], [15, 23, 3, 5, '#2f355c'], [9, 28, 4, 1, '#ffffff'], [15, 28, 4, 1, '#ffffff'],
      [12, 12, 4, 2, shade], [9, 13 + r, 10, 10 - r, shirt], [16, 13 + r, 3, 10 - r, shirtDark],
      [6, 14 + r, 3, 7, shirt], [6, 21 + r, 3, 2, skin], [19, 14 + r, 3, 7, shirtDark], [19, 21 + r, 3, 2, shade],
      [9, 13 + r, 10, 2, '#e0475b'], [15, 15 + r, 3, 4, '#e0475b'],
      [8, 3 + r, 12, 9, skin], [18, 4 + r, 2, 8, shade], [8, 1 + r, 12, 3, '#6b4a26'], [7, 3 + r, 3, 3, '#6b4a26'], [13, r, 5, 1, '#6b4a26'],
      [10, 6 + r, 3, 1, INK], [15, 6 + r, 3, 1, INK], [10, 7 + r, 3, 1, shade], [15, 7 + r, 3, 1, shade],
      [11, 9 + r, 4, 1, '#8a4b1f'], [5, 9 + r, 7, 1, '#ffffff'], [4, 8 + r, 2, 3, '#ff5a5a'],
    ];
  }
  function human(step, look, scared) {
    const [skin, shade] = [['#f0bd94', '#cf9670'], ['#a86b42', '#875132'], ['#d89a6e', '#b87c52'], ['#7d4d30', '#623a23']][look % 4];
    const hair = ['#3b2a20', '#8a4b1f', '#1f1b2e', '#c9793a'][(look >> 2) % 4];
    const up = [[4, 5, 3, 9, '#f3efe2'], [4, 2, 3, 3, skin], [21, 5, 3, 9, '#d3cdb8'], [21, 2, 3, 3, shade]];
    const wave = [[6, 14, 3, 8, '#f3efe2'], [6, 22, 3, 2, skin], [19, 13, 4, 3, '#d3cdb8'], [21, 8, 2, 5, skin], [step ? 22 : 20, 5, 3, 3, skin]];
    return [
      [10, 23, 4, 5, '#4a63a8'], [15, 23, 4, 5, '#3b5090'], [9, 28, 5, 1, '#ffffff'], [15, 28, 5, 1, '#ffffff'],
      ...(scared ? up : wave),
      [12, 12, 4, 2, shade], [9, 13, 10, 10, '#f3efe2'], [16, 13, 3, 10, '#d3cdb8'], [12, 13, 4, 1, skin], [11, 17, 5, 3, '#8fbcff'],
      [8, 3, 12, 9, skin], [18, 5, 2, 7, shade], [8, 0, 12, 3, hair], [7, 1, 2, 5, hair], [18, 1, 3, 4, hair],
      ...(scared ? [[10, 5, 3, 3, '#ffffff'], [15, 5, 3, 3, '#ffffff'], [11, 6, 1, 1, INK], [16, 6, 1, 1, INK], [12, 9, 3, 2, '#7a2338']]
        : [[11, 6, 1, 2, INK], [16, 6, 1, 2, INK], [11, 9, 5, 1, '#a34a4a'], [10, 8, 1, 1, '#a34a4a'], [16, 8, 1, 1, '#a34a4a']]),
    ];
  }
  function fatty(step, look) {
    const [skin, shade, dark] = ['#c7a4ff', '#9c78de', '#6f51ad'];
    const [shirt, shirtDark] = [['#51407f', '#3d3063'], ['#a34e6b', '#7d3a52'], ['#4f8a86', '#3b6a67']][look % 3];
    const j = step ? 1 : 0;
    return [
      [9, 24, 5, 4, '#3a3360'], [18, 24, 5, 4, '#2d284d'], [7, 28, 7, 1, '#22253f'], [18, 28, 7, 1, '#22253f'],
      [2, 13 + j, 7, 3, shade], [1, 12 + j, 1, 1, shade], [0, 14 + j, 2, 1, shade], [1, 16 + j, 1, 1, shade],
      [7, 11, 18, 5, shirt], [21, 11, 4, 5, shirtDark],
      [5, 15, 22, 7 + j, skin], [4, 17, 24, 4, skin], [7, 22 + j, 18, 2, skin], [24, 16, 3, 6 + j, shade], [9, 23 + j, 15, 1, shade], [27, 17, 1, 4, shade],
      [15, 19 + j, 2, 1, dark], [8, 15, 3, 1, shirt], [14, 15, 4, 1, shirt], [21, 15, 3, 1, shirtDark],
      [10, 2, 12, 9, skin], [20, 3, 2, 8, shade], [11, 10, 9, 1, shade],
      [11, 4, 3, 3, '#ffffff'], [11, 5, 2, 1, INK], [17, 5, 3, 2, '#ffffff'], [17, 5, 1, 1, INK],
      [11, 8, 8, 2, '#4b1f52'], [12, 8, 1, 1, '#ffffff'], [15, 9, 1, 1, '#ffffff'], [17, 8, 1, 1, '#ffffff'],
      ...(look % 2 ? [[11, 0, 10, 2, '#4a3a70'], [10, 1, 3, 2, '#4a3a70'], [19, 1, 3, 2, '#4a3a70']] : [[14, -2, 3, 4, '#ff9db5'], [13, 0, 5, 2, '#ff9db5'], [15, -1, 1, 2, '#d9668a']]),
    ];
  }
  function stone(step, look) {
    const [face, shade, light] = ['#a5a3c4', '#7b799e', '#c9c7e0'];
    return [
      [3, 2, 14, 16, face], [5, 0, 10, 2, face], [15, 2, 3, 16, shade], [13, 0, 3, 2, shade], [5, 1, 6, 1, light], [3, 3, 1, 12, light],
      [6, 5, 1, 4, shade], [7, 5, 1, 1, shade], [8, 6, 1, 1, shade], [7, 7, 1, 1, shade], [8, 8, 1, 1, shade], [10, 5, 1, 4, shade], [12, 5, 1, 4, shade], [13, 5, 1, 1, shade], [14, 6, 1, 1, shade], [13, 7, 1, 1, shade],
      ...(look % 2 ? [[4, 14, 3, 2, '#5f8f58'], [12, 15, 3, 2, '#5f8f58']] : [[9, 11, 1, 2, shade], [10, 13, 1, 2, shade]]),
      [0, 17, 20, 3, '#3b3347'], [2, 16, 5, 1, '#3b3347'], [13, 16, 5, 1, '#3b3347'],
    ];
  }
  function slime(step, look, scared, kind) {
    const [skin, shade, light] = { npm: ['#ff8f8f', '#d45f68', '#ffc4bd'], pip: ['#8fbcff', '#5d8bdc', '#c8ddff'], docker: ['#6fdcec', '#3fa9c0', '#b9f3f8'] }[kind];
    const s = step ? 1 : 0;
    return [
      [8, 2 + s, 14, 2, skin], [5, 4 + s, 20, 3, skin], [3, 7 + s, 24, 6, skin], [1, 13, 28, 6, skin], [0, 16, 30, 4, skin],
      [24, 7 + s, 3, 6, shade], [26, 13, 3, 6, shade], [2, 19, 27, 1, shade], [7, 5 + s, 4, 2, light], [5, 7 + s, 2, 3, light],
      [9, 9 + s, 4, 5, '#ffffff'], [17, 9 + s, 4, 5, '#ffffff'], [10, 11 + s, 2, 2, INK], [18, 11 + s, 2, 2, INK],
      [12, 15 + s, 6, 2, '#4b1f3a'], [13, 15 + s, 1, 1, '#ffffff'], [16, 15 + s, 1, 1, '#ffffff'],
    ];
  }
  const DRAW = { zombie: [zombie, 24, 29], infected: [sick, 24, 29], human: [human, 25, 29], junk: [fatty, 28, 29], grave: [stone, 20, 20], npm: [slime, 30, 20], pip: [slime, 30, 20], docker: [slime, 30, 20] };
  const PAD = 3;
  const sprites = new Map();
  /** Draws the blocks once on a tiny canvas with a dark line around them, plus the same shape in one light color. */
  function sprite(kind, look, step, scared, turned) {
    const id = [kind, look % 60, step, scared ? 1 : 0, turned ? 1 : 0].join();
    if (sprites.has(id)) return sprites.get(id);
    const [draw, w, h] = DRAW[kind];
    const blocks = draw(step, look % 60, scared, kind).map(([x, y, bw, bh, color]) => [turned ? w - x - bw : x, y, bw, bh, color]);
    const make = () => Object.assign(document.createElement('canvas'), { width: w + PAD * 2, height: h + PAD * 2 });
    const paint = (c, dx, dy, color) => {
      for (const [x, y, bw, bh, own] of blocks) {
        c.fillStyle = color || own;
        c.fillRect(x + PAD + dx, y + PAD + dy, bw, bh);
      }
    };
    const [image, glow] = [make(), make()];
    const [c, g] = [image.getContext('2d'), glow.getContext('2d')];
    for (const [dx, dy] of [[-1, 0], [1, 0], [0, -1], [0, 1]]) paint(c, dx, dy, INK);
    paint(c, 0, 0);
    for (const [dx, dy] of [[-2, 0], [2, 0], [0, -2], [0, 2], [-1, -1], [1, 1], [-1, 1], [1, -1]]) paint(g, dx, dy, '#ffffff');
    const made = { image, glow, blocks, w, h };
    sprites.set(id, made);
    return made;
  }

  // The pistol, held in a glove, seen from the side. Turned in steps, so it keeps its pixels.
  const PISTOL = [
    [0, 13, 22, 11, '#2f3358'], [0, 13, 22, 2, '#434875'], [0, 22, 22, 2, '#22253f'],
    [20, 12, 5, 13, '#e0475b'], [20, 12, 1, 13, '#a8324a'], [20, 12, 5, 1, '#ff8a8a'],
    [31, 12, 7, 5, '#7a4a35'], [30, 17, 7, 4, '#7a4a35'], [29, 21, 7, 5, '#7a4a35'], [29, 25, 7, 1, '#54301f'],
    [32, 10, 20, 3, '#474d68'], [32, 4, 25, 6, '#767e9e'], [32, 4, 25, 1, '#c3c9de'], [32, 9, 25, 1, '#565c7a'],
    [34, 5, 1, 4, '#474d68'], [36, 5, 1, 4, '#474d68'], [38, 5, 1, 4, '#474d68'], [44, 5, 6, 2, '#22253a'], [55, 5, 2, 4, '#22253a'],
    [33, 3, 2, 1, '#22253a'], [54, 2, 2, 2, '#ff5a5a'],
    [46, 13, 1, 3, '#474d68'], [40, 16, 7, 1, '#474d68'], [42, 13, 1, 2, '#c3c9de'],
    [25, 12, 9, 11, '#f3efe2'], [25, 12, 9, 1, '#fffdf4'], [25, 21, 9, 2, '#cfc9b4'], [31, 10, 10, 3, '#f3efe2'], [31, 12, 10, 1, '#cfc9b4'],
    [33, 14, 8, 3, '#f3efe2'], [33, 16, 8, 1, '#bdb69f'], [32, 17, 8, 3, '#f3efe2'], [32, 19, 8, 1, '#bdb69f'], [31, 20, 8, 3, '#e6e0cd'], [31, 22, 8, 1, '#a39d89'],
  ];
  const GRIP = [33, 15]; // it turns around this point
  const MUZZLE = [24, -8]; // seen from there
  const turned = new Map();
  function pistol(degrees) {
    if (turned.has(degrees)) return turned.get(degrees);
    const make = (size) => { const canvas = Object.assign(document.createElement('canvas'), { width: size, height: size }); return [canvas, canvas.getContext('2d')]; };
    const [large, l] = make(480);
    for (const [dx, dy] of [[-1, 0], [1, 0], [0, -1], [0, 1], [0, 0]]) {
      for (const [x, y, w, h, color] of PISTOL) { l.fillStyle = dx || dy ? INK : color; l.fillRect((x - GRIP[0] + dx + 40) * 6, (y - GRIP[1] + dy + 40) * 6, w * 6, h * 6); }
    }
    const [small, c] = make(80);
    c.imageSmoothingEnabled = false;
    c.translate(40, 40);
    c.rotate(-degrees * Math.PI / 180);
    c.drawImage(large, -40, -40, 80, 80);
    turned.set(degrees, small);
    return small;
  }

  // --- places. Drawn once at a quarter of the size, then scaled up.

  /** Paints a sky from a list of colors, with a checkered pattern between them. */
  function sky(c, w, h, colors) {
    const image = c.createImageData(w, h);
    const rgb = colors.map((hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)));
    const pattern = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
    for (let y = 0; y < h; y++) {
      const at = (y / h) * (rgb.length - 1);
      for (let x = 0; x < w; x++) {
        const next = at % 1 > (pattern[(y % 4) * 4 + (x % 4)] + 0.5) / 16 ? 1 : 0;
        const color = rgb[Math.min(rgb.length - 1, Math.floor(at) + next)];
        image.data.set([...color, 255], (y * w + x) * 4);
      }
    }
    c.putImageData(image, 0, 0);
  }
  /** Small text made of dots, for signs in the world. */
  function sign(c, text, x, y, color) {
    c.fillStyle = color;
    for (const [dx, dy, w] of dots(text).runs) c.fillRect(x + dx, y + dy, w, 1);
  }

  /** "ground" is where the back row stands, "front" where the front row stands, both in the small size. */
  const PLACES = {
    servers(c, w, h, ground, front, block, random, clear) {
      const top = ground - 6;
      sky(c, w, top + 1, ['#0f1024', '#14162a', '#1d1b3d', '#33254f', '#5a3560', '#8a4a66']);
      for (let i = 0; i < w / 4; i++) block(random() * w, random() * top * 0.55, 1, 1, random() > 0.7 ? '#b9b7d6' : '#55577f');
      const [mx, my, mr] = [Math.round(w * 0.84), Math.round(h * 0.2), Math.max(8, Math.round(Math.min(w, h) * 0.055))];
      if (w >= 200) for (let y = -mr; y <= mr; y++) { const half = Math.round(Math.sqrt(mr * mr - y * y + mr * 0.6)); block(mx - half, my + y, half * 2, 1, '#f3efe2'); }
      if (w >= 200) for (const [x, y, s] of [[-0.5, -0.4, 0.3], [0.2, 0.15, 0.4], [-0.55, 0.35, 0.2], [0.4, -0.5, 0.2]]) block(mx + x * mr, my + y * mr, s * mr, s * mr, '#d8d1b8');
      for (const [color, edge, lit, low, high, step] of [['#2c2348', '#372a55', 0.03, 0.34, 0.62, 15], ['#1f1d3c', '#2a274d', 0.1, 0.2, 0.46, 23], ['#17172f', '#22223f', 0.13, 0.12, 0.27, 31]]) {
        for (let x = -5; x < w;) {
          const bw = Math.round(step * (0.8 + random() * 0.7));
          const bh = Math.round(top * (low + random() * (high - low)));
          block(x, top - bh, bw, bh, color);
          block(x, top - bh, bw, 1, edge);
          if (random() > 0.65) { block(x + bw * 0.3, top - bh - 5, 1, 5, color); block(x + bw * 0.3 - 1, top - bh - 5, 3, 1, color); }
          if (random() > 0.75) { block(x + bw * 0.55, top - bh - 4, 5, 3, color); block(x + bw * 0.55 + 1, top - bh - 1, 1, 1, color); }
          for (let wy = top - bh + 4; wy < top - 3; wy += 5) {
            for (let wx = x + 2; wx < x + bw - 3; wx += 4) if (random() < lit) block(wx, wy, 2, 3, random() > 0.25 ? '#ffd35c' : '#ff9d6b');
          }
          x += bw + Math.round(random() * 2);
        }
      }
      // A motel that every developer knows.
      const word = 'localhost';
      const sw = dots(word).width;
      const sx = Math.round(w * (w < 200 ? 0.04 : 0.07));
      const sy = clear - 16; // above the names of the back row
      if (clear) {
        block(sx + 4, sy + 14, 2, top - sy, '#0f1024');
        block(sx + sw + 1, sy + 14, 2, top - sy, '#0f1024');
        block(sx - 1, sy, sw + 10, 15, '#0f1024');
        block(sx, sy + 1, sw + 8, 13, '#3a1f44');
        sign(c, word, sx + 4, sy + 4, '#ff7bac');
      }
      block(0, top, w, 2, '#4b4470');
      block(0, top + 2, w, front - ground - 1, '#35325a');
      for (let x = 6; x < w; x += 24) block(x, top + 2, 1, front - ground - 1, '#2c294c');
      const curb = top + front - ground + 1;
      block(0, curb, w, 2, '#5d5786');
      block(0, curb + 2, w, 1, '#0f1024');
      block(0, curb + 3, w, h, '#20213a');
      for (let i = 0; i < w * 1.2; i++) block(random() * w, curb + 4 + random() * (h - curb), 1, 1, random() > 0.5 ? '#262845' : '#1a1b31');
      for (let x = 8; x < w; x += 34) block(x, front + Math.round((h - front) * 0.42), 16, 2, '#6d6a92');
      for (const x of w < 200 ? [Math.round(w * 0.9)] : [Math.max(Math.round(w * 0.3), sx + sw + 26), Math.round(w * 0.76)]) {
        const y = Math.round(top - h * 0.16);
        block(x, y, 2, top + 4 - y, '#0f1024'); block(x - 5, y, 7, 2, '#0f1024'); block(x - 6, y + 2, 5, 2, '#ffe9a8');
        c.globalAlpha = 0.07;
        for (let i = 0; i < top + 5 - y - 4; i++) block(x - 6 - i * 0.35, y + 4 + i, 5 + i * 0.7, 1, '#ffe9a8');
        c.globalAlpha = 1;
      }
    },
    junk(c, w, h, ground, front, block, random, clear) {
      const top = ground - 8;
      sky(c, w, top + 1, ['#0c1222', '#10192b', '#15283a', '#1f4048', '#356056', '#5e8a68']);
      for (let i = 0; i < w / 6; i++) block(random() * w, random() * top * 0.5, 1, 1, random() > 0.7 ? '#b9d6c9' : '#4a6a72');
      const [mx, my, mr] = [Math.round(w * 0.16), Math.round(h * 0.24), Math.max(10, Math.round(Math.min(w, h) * 0.085))];
      if (w >= 200) for (let y = -mr; y <= mr; y++) { const half = Math.round(Math.sqrt(mr * mr - y * y + mr * 0.6)); block(mx - half, my + y, half * 2, 1, '#e9f0d2'); }
      if (w >= 200) for (const [x, y, s] of [[-0.5, -0.4, 0.3], [0.2, 0.15, 0.4], [-0.45, 0.35, 0.2]]) block(mx + x * mr, my + y * mr, s * mr, s * mr, '#c9d3ae');
      for (const [color, size, base] of [['#1d3a40', 0.2, 0.0], ['#162c33', 0.12, 1.7]]) {
        for (let x = 0; x < w; x++) { const y = Math.round(top - h * size * (0.55 + 0.45 * Math.sin(x / (w * 0.13) + base))); block(x, y, 1, top - y + 2, color); }
      }
      for (const [at, s] of [[0.06, 1], [0.93, 1.25]]) { // bare trees
        const x = Math.round(w * at);
        const tall = Math.round(h * 0.26 * s);
        block(x, top - tall, 3, tall + 2, '#0c1720');
        for (const [d, y, len] of [[1, 0.55, 9], [-1, 0.68, 8], [1, 0.82, 6], [-1, 0.94, 5], [-1, 0.42, 5]]) {
          for (let i = 0; i < len * s; i++) block(x + (d > 0 ? 2 : 0) + d * i, top - tall * y - i * 0.7, 2, 2, '#0c1720');
        }
      }
      const word = 'node_modules';
      const sw = dots(word).width;
      const gx = Math.round(w / 2 - sw / 2);
      const gy = clear - 12;
      const gate = clear && w > sw + 30;
      if (gate) {
        block(gx - 9, gy - 2, 4, top - gy + 4, '#0c1720'); block(gx + sw + 5, gy - 2, 4, top - gy + 4, '#0c1720');
        block(gx - 11, gy - 4, 8, 2, '#0c1720'); block(gx + sw + 3, gy - 4, 8, 2, '#0c1720');
        block(gx - 6, gy, sw + 12, 13, '#0c1720');
        sign(c, word, gx, gy + 3, '#8fb59a');
      }
      for (let x = 1; x < w; x += 6) if (!gate || x < gx - 12 || x > gx + sw + 10) { block(x, top - 13, 1, 14, '#0c1720'); block(x - 1, top - 12, 3, 1, '#0c1720'); }
      for (const [a, b] of gate ? [[0, gx - 9], [gx + sw + 9, w]] : [[0, w]]) { block(a, top - 9, b - a, 1, '#0c1720'); block(a, top - 3, b - a, 1, '#0c1720'); }
      block(0, top, w, h, '#1d3532');
      block(0, top, w, 1, '#3c6454');
      block(0, front - 2, w, h, '#192c2c');
      for (let i = 0; i < w * 1.6; i++) { const y = top + 3 + random() * (h - top); block(random() * w, y, 1, 2, random() > 0.4 ? '#2b4b43' : '#14252a'); }
      c.globalAlpha = 0.1;
      for (let i = 0; i < 9; i++) block(random() * w - 30, top - 6 + random() * (front - top), 40 + random() * 60, 2, '#c9ecd2');
      c.globalAlpha = 1;
    },
    caches(c, w, h, ground, front, block, random) {
      const top = ground + 2;
      block(0, 0, w, h, '#241c2e');
      for (let y = 0, row = 0; y < top; y += 6, row++) {
        for (let x = row % 2 ? -6 : 0; x < w; x += 12) block(x, y, 11, 5, ['#2d2236', '#2b2135', '#30243a', '#291f32'][Math.floor(random() * 4)]);
      }
      const lamps = (w < 200 ? [0.5] : [0.23, 0.77]).map((at) => [Math.round(w * at), Math.round(h * (w < 200 ? 0.34 : 0.33))]);
      for (const [x, y] of lamps) {
        for (const [spread, light] of [[0.9, 0.05], [0.62, 0.06], [0.36, 0.07]]) {
          c.globalAlpha = light;
          for (let i = 0; i < h - y; i++) { const half = 6 + i * spread; block(x - half, y + i, half * 2, 1, '#ffcf8a'); }
        }
        c.globalAlpha = 1;
        block(x, 0, 1, y - 5, '#120e18');
        block(x - 3, y - 6, 7, 2, '#4f8a86'); block(x - 6, y - 4, 13, 2, '#4f8a86'); block(x - 8, y - 2, 17, 2, '#3b6a67'); block(x - 3, y, 7, 2, '#fff3cf');
      }
      const pipe = (x, y, pw, ph) => { block(x, y, pw, ph, '#5b6b78'); if (pw > ph) { block(x, y, pw, 1, '#8296a3'); block(x, y + ph - 1, pw, 1, '#3c4854'); } else { block(x, y, 1, ph, '#8296a3'); block(x + pw - 1, y, 1, ph, '#3c4854'); } };
      const py = Math.round(h * 0.42);
      pipe(0, py, w * 0.2, 5); pipe(w * 0.2 - 1, py - 1, 7, 7); pipe(w * 0.2, py + 5, 5, top - py - 5); pipe(w * 0.84, 0, 5, py + 12); pipe(w * 0.84 - 1, py + 11, 7, 7); pipe(w * 0.84 + 5, py + 12, w * 0.2, 5);
      block(w * 0.08, py - 1, 4, 7, '#8296a3'); block(w * 0.94, py + 11, 4, 7, '#8296a3');
      for (const [at, n] of [[0.05, 3], [0.9, 2]]) { // boxes nobody opens
        for (let i = 0; i < n; i++) { const [x, y] = [Math.round(w * at + (i % 2) * 14), Math.round(top - 11 - Math.floor(i / 2) * 11)]; block(x, y, 13, 11, '#8a5f3c'); block(x, y, 13, 1, '#b07d52'); block(x + 5, y, 3, 4, '#d9b27c'); block(x + 12, y, 1, 11, '#6b472b'); }
      }
      block(0, top, w, h, '#2b2432');
      block(0, top, w, 1, '#57455a');
      for (let y = top + 6, gap = 7; y < h; y += gap, gap += 3) block(0, y, w, 1, '#231d2a');
      for (let i = 0; i < w; i++) block(random() * w, top + 2 + random() * (h - top), 1, 1, random() > 0.5 ? '#352c3d' : '#201a27');
      for (const [x, y, pw] of [[0.24, 0.55, 26], [0.7, 0.8, 34]]) { const at = front + (h - front) * y * 0.3; block(w * x, at, pw, 3, '#3d4a5c'); block(w * x + 4, at, pw * 0.4, 1, '#6a7f96'); }
    },
  };
  /** "clear" is where the names of the back row begin, 0 means no sign. Paints one place on a canvas of any size. It never contains a name, so the score card can use it. */
  function drawPlace(canvas, name, unit, ground, front, clear) {
    const [w, h] = [Math.ceil(canvas.width / unit), Math.ceil(canvas.height / unit)];
    const small = Object.assign(document.createElement('canvas'), { width: w, height: h });
    const c = small.getContext('2d');
    let seed = 41;
    const random = () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };
    const block = (x, y, bw, bh, color) => { c.fillStyle = color; c.fillRect(Math.round(x), Math.round(y), Math.round(bw), Math.round(bh)); };
    PLACES[name](c, w, h, Math.round(ground / unit), Math.round(front / unit), block, random, Math.round((clear || 0) / unit));
    const big = canvas.getContext('2d');
    big.imageSmoothingEnabled = false;
    big.drawImage(small, 0, 0, w * unit, h * unit);
  }

  // --- the stage: who stands where. In front is what you can shoot, behind is what needs a second thought.

  const stage = $('stage');
  const world = $('world');
  const ctx = world.getContext('2d');
  const actors = new Map();
  let seats = { front: [], back: [] }; // keys, one for each place in a row
  let waiting = 0;
  let view = { w: 0, h: 0 };
  let backdrop = null;
  let hover = '';
  let running = false;
  let nap = 0;
  let lastFrame = 0;
  let shake = 0;
  let white = 0;
  let bomb = null;
  let pieces = [];
  let floats = [];
  let holes = [];
  const gun = { x: 0, face: 1, aim: null, kick: 0, tracer: null };
  let streak = { count: 0, at: 0 };

  function measureStage() {
    const [w, h] = [stage.clientWidth, stage.clientHeight];
    const phone = w < 700;
    const bar = document.querySelector('footer').offsetHeight;
    const top = parseFloat(getComputedStyle($('goal')).top) + (phone ? 100 : 112);
    const gunRoom = Math.max(34, Math.min(phone ? 72 : 104, (h - bar - top) * (phone ? 0.22 : 0.19)));
    const front = h - bar - gunRoom - (phone ? 40 : 46);
    const tall = Math.min((front - top) * 0.52, phone ? 124 : Math.max(270, h * 0.27), w * 0.36);
    const scale = Math.max(2, Math.floor(tall / 30));
    return { w, h, phone, bar, top, front, back: Math.round(front - scale * 30 * 0.56), scale, unit: phone ? 3 : 4, gunRoom };
  }

  /** Everybody who wants to be on the stage in this place, biggest first. */
  function cast() {
    const twice = ' Click twice to shoot it.';
    if (scene === 'servers') {
      const all = servers.map((s) => ({
        key: s.key, kind: s.state, bytes: s.ram, name: s.name, note: size(s.ram), full: s.name + ', ' + portsOf(s),
        why: s.why + '.' + (s.state === 'zombie' ? ' Click to shoot it.' : twice), label: (s.state === 'zombie' ? 'Shoot ' : 'Shoot, needs two clicks: ') + s.name + ', ' + size(s.ram),
      }));
      return { front: all.filter((a) => a.kind === 'zombie'), back: all.filter((a) => a.kind !== 'zombie') };
    }
    if (scene === 'junk') {
      if (!junk.folder || junk.scanning || $('setup').hidden === false) return { front: [], back: [] };
      // "frontend" alone says nothing, so those also get the name of the folder around them.
      const nameOf = (path) => {
        const parts = path.split('/');
        const [name, around] = [parts.at(-2) || path, parts.at(-3)];
        return around && /^(frontend|backend|client|server|web|www|app|api|ui|site|dashboard)$/i.test(name) ? around + '/' + name : name;
      };
      return {
        front: junk.items.slice(0, 8).map((j) => ({
          key: j.key, kind: 'junk', bytes: j.size, name: nameOf(j.path), note: size(j.size), full: j.path + ', ' + size(j.size),
          why: 'Not touched for ' + j.days + ' days. Click twice to bury it. You can undo.', label: 'Bury, needs two clicks: ' + j.path + ', ' + size(j.size),
        })),
        back: junk.graves.map((g) => ({
          key: g.key, kind: 'grave', bytes: g.size, name: nameOf(g.path), note: size(g.size), full: g.path + ', ' + size(g.size),
          why: 'Buried, but it still takes up space. ' + (g.canUndo ? 'Click to dig it up again.' : 'It cannot be put back.'), label: 'Undo, dig up ' + g.path,
        })),
      };
    }
    return {
      front: (extras ? extras.caches : []).map((c) => ({
        key: c.key, kind: c.key, bytes: c.size, name: c.key === 'docker' ? 'Docker' : c.key, note: size(c.size), full: c.name + ', ' + size(c.size),
        why: (c.key === 'docker' ? 'Containers, volumes and named images stay.' : 'Packages are downloaded again when you need them.') + ' Click twice to clean it.', label: 'Clean, needs two clicks: ' + c.name + ', ' + size(c.size),
      })),
      back: [],
    };
  }

  /** The biggest stand in the middle. */
  const middleOut = (n) => Array.from({ length: n }, (_, i) => i).sort((a, b) => Math.abs(a - (n - 1) / 2) - Math.abs(b - (n - 1) / 2));

  /** Fills the places of one row. Nobody moves when one dies, so your next target stays where it is. */
  function seat(row, list, fresh) {
    const wide = row === 'front' ? Math.max(view.phone ? 112 : 136, view.scale * 25) : view.phone ? 104 : 140;
    const want = Math.min(list.length, Math.max(1, Math.floor((view.w - 16) / wide)));
    const alive = new Set(list.map((a) => a.key));
    let keys = seats[row].map((key) => (alive.has(key) ? key : ''));
    if (fresh || keys.length < want) {
      keys = Array(want).fill('');
      middleOut(want).forEach((place, i) => { keys[place] = list[i].key; });
    } else {
      const here = new Set(keys);
      const next = list.filter((a) => !here.has(a.key));
      for (const place of middleOut(keys.length)) if (!keys[place] && next.length) keys[place] = next.shift().key;
    }
    seats[row] = keys;
    return Math.min((view.w - 16) / Math.max(1, keys.length), wide * 1.4);
  }

  function sync(fresh) {
    if (!view.w) return;
    const { front, back } = cast();
    const gap = { front: seat('front', front, fresh), back: seat('back', back, fresh) };
    waiting = front.length + back.length - [...seats.front, ...seats.back].filter(Boolean).length;
    const byKey = new Map([...front.map((a) => [a.key, a]), ...back.map((a) => [a.key, a])]);
    const seated = new Set([...seats.front, ...seats.back]);
    for (const [key, a] of actors) if (!seated.has(key) && !a.sinking) leave(a);

    // People behind stand in the gaps between the ones in front, when there are enough gaps.
    const n = seats.front.length;
    const holesInRow = Array.from({ length: n + 1 }, (_, i) => view.w / 2 + (i - n / 2) * gap.front).filter((x) => x > 60 && x < view.w - 60);
    const between = n && gap.front >= (view.phone ? 104 : 130) && holesInRow.length >= seats.back.length
      ? middleOut(holesInRow.length).slice(0, seats.back.length).map((i) => holesInRow[i]).sort((a, b) => a - b) : null;

    for (const row of ['front', 'back']) {
      seats[row].forEach((key, i) => {
        const want = byKey.get(key);
        if (!want) return;
        const goal = Math.round(row === 'back' && between ? between[i] : view.w / 2 + (i - (seats[row].length - 1) / 2) * gap[row]);
        const room = Math.round(row === 'back' && between ? gap.front : gap[row]) - 6;
        let a = actors.get(key);
        if (!a) {
          // Neighbours never wear the same hat.
          let look = hash(key) % 60;
          const worn = [...actors.values()].filter((other) => other.row === row).map((other) => other.look % 5);
          for (let n = 0; n < 5 && worn.includes(look % 5); n++) look = (look + 1) % 60;
          a = { key, look, born: performance.now() + (loaded && !fresh ? 0 : i * 70), node: makeTarget(key) };
          actors.set(key, a);
        }
        Object.assign(a, want, { row, room, feet: view[row] });
        const [, w, h] = DRAW[a.kind];
        const base = row === 'back' ? Math.max(2, Math.round(view.scale * 0.68)) : scene === 'caches' ? Math.min(view.scale * 1.4, (a.room - 10) / w) : view.scale;
        const heavy = Math.max(0, Math.min(1, scene === 'servers' ? Math.log2(a.bytes / 67108864) / 4 : Math.log2(a.bytes / 209715200) / 4));
        a.scale = Math.max(2, Math.floor(base * (0.74 + heavy * 0.26) + 0.4));
        a.turned = goal < view.w / 2 - 8; // everybody walks towards the middle
        [a.w, a.h] = [w * a.scale, h * a.scale];
        if (a.goal !== goal) {
          a.from = a.x === undefined ? (goal < view.w / 2 ? -a.w : view.w + a.w) : a.x;
          a.goal = goal;
          a.start = Math.max(a.born, performance.now());
          a.time = a.x === undefined ? 620 + (a.look % 5) * 60 : 300;
        }
        dressTarget(a);
      });
    }
    wake();
  }
  function leave(a) {
    dropTarget(a);
    actors.delete(a.key);
    if (hover === a.key) point('');
  }
  /** Takes the button of a character away. If the keyboard was on it, the neighbour gets the focus. */
  function dropTarget(a) {
    const focused = document.activeElement === a.node;
    a.node.remove();
    if (!focused) return;
    const next = [...actors.values()].filter((b) => b !== a && b.node.isConnected && !busy.has(b.key))
      .sort((b, c) => (b.row === 'back') - (c.row === 'back') || Math.abs(b.goal - a.goal) - Math.abs(c.goal - a.goal))[0];
    focusedAt = performance.now(); // something else has the focus now, so wait a moment
    (next ? next.node : safeButton()).focus({ preventScroll: true });
  }

  // Every character has a real button on top, so the keyboard and screen readers can play too.
  function makeTarget(key) {
    const node = button('', '', () => act(key), 'target');
    node.dataset.key = key;
    const tag = el('span', 'tag');
    tag.append(el('b'), el('span'));
    node.append(tag);
    node.addEventListener('pointerenter', (event) => { if (event.pointerType !== 'touch') point(key); });
    node.addEventListener('pointerleave', () => { if (hover === key) point(''); });
    node.addEventListener('focus', () => { if (node.matches(':focus-visible')) point(key); });
    node.addEventListener('blur', () => { if (hover === key) point(''); });
    $('targets').append(node);
    return node;
  }
  function dressTarget(a) {
    const isArmed = armed.id === a.key;
    const below = a.row === 'front' ? (view.phone ? 38 : 44) : 0;
    const above = a.row === 'back' ? (view.phone ? 40 : 46) : 0;
    const w = Math.min(a.room, Math.max(a.w, 90));
    a.node.className = ['target', a.kind, a.row, isArmed ? 'armed' : '', a.arrived ? 'here' : ''].join(' ');
    a.node.style.width = w + 'px';
    a.node.style.height = a.h + below + above + 'px';
    a.node.style.transform = 'translate(' + Math.round(a.goal - w / 2) + 'px, ' + Math.round(a.feet - a.h - above) + 'px)';
    a.node.style.setProperty('--room', a.room + 'px');
    a.node.setAttribute('aria-label', (isArmed ? 'Click again. ' : '') + a.label);
    const [name, note] = a.node.firstChild.children;
    name.textContent = a.name;
    note.textContent = isArmed ? 'Click again' : busy.has(a.key) ? 'Wait' : a.note;
  }
  function point(key) {
    if (hover === key) return;
    hover = key;
    showInfo();
    const a = actors.get(key);
    if (a) gun.aim = { x: a.goal, y: a.feet - a.h * 0.6 };
    wake();
  }

  function drawActor(a, now) {
    const t = calm.matches ? 1 : Math.max(0, Math.min(1, (now - a.start) / a.time));
    const alive = a.row === 'front' || a.kind !== 'grave';
    const rising = a.kind === 'junk' || a.kind === 'grave';
    const dropping = scene === 'caches';
    a.x = rising || dropping ? (a.x === undefined || a.arrived ? a.goal : a.goal) : a.from + (a.goal - a.from) * t;
    if (t === 1 && !a.arrived) {
      a.arrived = true;
      a.node.classList.add('here');
      if (dropping && !calm.matches) dust(a.goal, a.feet, COLOR[a.kind], 6);
    }
    if (now < a.start && !a.arrived) return;
    const scared = a.kind === 'human' && (armed.id === a.key || hover === a.key);
    const step = calm.matches || !alive ? 0 : Math.floor(now / (t < 1 ? 130 : scared ? 110 : 480) + a.look) % 2;
    const { image, glow } = sprite(a.kind, a.look, step, scared, a.turned && a.kind !== 'grave');
    const s = a.scale;
    let y = a.feet - a.h;
    if (dropping && t < 1) y -= Math.round((1 - t * t) * a.feet);
    const x = Math.round(a.x - a.w / 2) + (busy.has(a.key) && !calm.matches ? (Math.floor(now / 50) % 2) * 4 - 2 : 0);
    // Coming out of the ground, or going back in.
    let hidden = rising && t < 1 ? 1 - t : 0;
    if (a.sinking) hidden = Math.min(1, (now - a.sinking) / 420);
    ctx.fillStyle = 'rgba(8, 8, 20, .4)';
    if (a.kind !== 'grave') for (const [i, trim] of [[0, 2], [1, 0], [2, 2]]) ctx.fillRect(x + trim * s, a.feet - s + i * Math.ceil(s / 2), a.w - trim * 2 * s, Math.ceil(s / 2));
    const rows = image.height - Math.round(hidden * image.height);
    if (rows < 1) return;
    const top = y - PAD * s + (image.height - rows) * s;
    const put = (what) => ctx.drawImage(what, 0, 0, image.width, rows, x - PAD * s, top, image.width * s, rows * s);
    if ((hover === a.key || armed.id === a.key) && a.arrived && !a.sinking) put(glow);
    put(image);
  }

  // --- the pistol. It follows your pointer and kicks when you fire.

  /** Where the pistol wants to be: beside the pointer, on the side of the middle, so it always points outwards. */
  function gunGoal() {
    const reach = Math.min(190, view.w * 0.17);
    if (!gun.aim) return view.w / 2 - reach / 2;
    if (gun.aim.x < view.w * 0.42) gun.face = -1;
    if (gun.aim.x > view.w * 0.58) gun.face = 1;
    return Math.max(50, Math.min(view.w - 50, gun.aim.x - gun.face * reach));
  }
  function drawGun(now) {
    const s = view.gunRoom >= 92 ? 4 : view.gunRoom >= 68 ? 3 : 2;
    const kick = calm.matches ? 0 : Math.max(0, 1 - (now - gun.kick) / 190);
    const [gx, gy] = [Math.round(gun.x), view.h - view.bar - s * 4];
    const aim = gun.aim || { x: gx + gun.face * 200, y: gy - 150 };
    const steep = Math.atan2(Math.max(1, gy - aim.y), Math.max(1, (aim.x - gx) * gun.face)) * 180 / Math.PI;
    const degrees = Math.round((Math.max(12, Math.min(34, steep)) + kick * 18) / 4) * 4;
    const [cos, sin] = [Math.cos(degrees * Math.PI / 180), Math.sin(degrees * Math.PI / 180)];
    const [x, y] = [Math.round(gx - gun.face * cos * kick * 5 * s), Math.round(gy + sin * kick * 5 * s)];
    ctx.save();
    ctx.translate(x, y);
    ctx.scale(gun.face * s, s);
    ctx.drawImage(pistol(degrees), -40, -40);
    ctx.restore();
    if (!gun.tracer || gun.tracer.until <= now) return;
    const tipX = x + gun.face * (MUZZLE[0] * cos + MUZZLE[1] * sin) * s;
    const tipY = y + (MUZZLE[1] * cos - MUZZLE[0] * sin) * s;
    ctx.fillStyle = '#ffe9a8';
    for (let i = 2; i < 14; i++) if (i % 3) ctx.fillRect(Math.round(tipX + (gun.tracer.x - tipX) * (i / 14)) - 2, Math.round(tipY + (gun.tracer.y - tipY) * (i / 14)) - 2, 5, 5);
    for (const [bx, by, w, h, color] of [[-6, -2, 12, 4, '#ffd35c'], [-2, -6, 4, 12, '#ffd35c'], [-4, -4, 8, 8, '#ffd35c'], [-3, -2, 6, 4, '#fffdf4'], [-2, -3, 4, 6, '#fffdf4']]) {
      ctx.fillStyle = color;
      ctx.fillRect(Math.round(tipX + gun.face * cos * 4 * s) + bx * s, Math.round(tipY - sin * 4 * s) + by * s, w * s, h * s);
    }
  }

  function frame(now) {
    if (!running) return;
    const target = gunGoal();
    const list = [...actors.values()].filter((a) => a.goal !== undefined);
    const active = pieces.length || floats.length || shake > now || white > now || bomb || now - gun.kick < 260 || Math.abs(target - gun.x) > 1
      || list.some((a) => !a.arrived || a.sinking || busy.has(a.key) || now - a.start < a.time);
    const dt = Math.max(0, Math.min(0.05, (now - lastFrame) / 1000));
    lastFrame = now;
    gun.x = calm.matches ? target : gun.x + (target - gun.x) * Math.min(1, dt * 14);
    if (Math.abs(target - gun.x) <= 1) gun.x = target;
    ctx.imageSmoothingEnabled = false;
    ctx.save();
    ctx.drawImage(backdrop, 0, 0);
    if (shake > now) ctx.translate(Math.round(Math.random() * 10 - 5), Math.round(Math.random() * 8 - 4));
    if (shake > now) ctx.drawImage(backdrop, 0, 0);
    for (const o of holes) {
      ctx.fillStyle = 'rgba(243, 239, 226, .35)';
      ctx.fillRect(o.x - 6, o.y - 6, 12, 12);
      ctx.fillStyle = INK;
      ctx.fillRect(o.x - 4, o.y - 4, 8, 8);
    }
    for (const row of ['back', 'front']) for (const a of list) if (a.row === row) drawActor(a, now);
    for (const a of list) if (a.sinking && now - a.sinking > 420) actors.delete(a.key);

    pieces = pieces.filter((p) => p.until > now);
    for (const p of pieces) {
      p.vy += 1100 * dt;
      p.x += p.vx * dt;
      p.y = Math.min(p.floor, p.y + p.vy * dt);
      if (p.y === p.floor) p.vx *= 0.8;
      ctx.fillStyle = p.color;
      ctx.fillRect(Math.round(p.x), Math.round(p.y), p.s, p.s);
    }
    if (bomb) {
      const t = (now - bomb.at) / 550;
      if (t >= 1) { bomb = null; white = now + 160; shake = now + 650; }
      else {
        const [x, y, s] = [view.w / 2, t * t * view.front, 6];
        for (const [bx, by, w, h, color] of [[-4, -8, 8, 10, INK], [-3, -7, 6, 8, '#5f8f58'], [-3, -7, 2, 8, '#8cc77a'], [-2, 1, 4, 2, '#5f8f58'], [-5, -13, 3, 5, INK], [2, -13, 3, 5, INK], [-3, -11, 6, 4, '#43548a']]) {
          ctx.fillStyle = color;
          ctx.fillRect(Math.round(x) + bx * s, Math.round(y) + by * s, w * s, h * s);
        }
      }
    }
    if (!stopped) drawGun(now);
    floats = floats.filter((f) => f.until > now);
    for (const f of floats) {
      const left = (f.until - now) / 1500;
      if (left < 0.25 && Math.floor(now / 60) % 2) continue; // blinks out like in an old game
      paintDots(ctx, f.text, Math.round(f.x - dots(f.text).width * f.dot / 2), Math.round(f.y - (calm.matches ? 0 : (1 - left) * f.climb)), f.dot, f.color, INK);
    }
    if (white > now) { ctx.fillStyle = '#fffdf4'; ctx.fillRect(0, 0, view.w, view.h); }
    ctx.restore();
    // With reduced motion, only draw when something changes.
    if (calm.matches && !active) { running = false; return; }
    // Standing around needs only a few pictures per second, so sleep in between.
    if (active) requestAnimationFrame(frame);
    else nap = setTimeout(() => { nap = 0; requestAnimationFrame(frame); }, 120);
  }
  function wake() {
    if (nap) {
      clearTimeout(nap);
      nap = 0;
      running = false;
    }
    if (running || document.hidden || !view.w) return;
    running = true;
    lastFrame = performance.now();
    requestAnimationFrame(frame);
  }
  function resize(force) {
    const next = measureStage();
    if (!force && next.w === view.w && next.h === view.h && next.bar === view.bar) return;
    view = next;
    world.width = view.w;
    world.height = view.h;
    backdrop = Object.assign(document.createElement('canvas'), { width: view.w, height: view.h });
    const names = view.back - Math.max(2, Math.round(view.scale * 0.68)) * (scene === 'junk' ? DRAW.grave[2] : 30) - (view.phone ? 44 : 52);
    const room = names - 16 * view.unit > view.top + (scene === 'junk' ? 40 : 0); // for a sign between them and the numbers
    drawPlace(backdrop, scene, view.unit, view.back, view.front, room ? names : 0);
    holes = [];
    if (!gun.x) gun.x = gunGoal();
    sync(true);
    wake();
  }

  // --- a shot, and what happens after it

  function dust(x, y, color, count) {
    const now = performance.now();
    for (let i = 0; i < count; i++) pieces.push({ x, y, s: 4 + Math.floor(Math.random() * 2) * 4, color, vx: (Math.random() - 0.5) * 320, vy: -80 - Math.random() * 260, floor: y + 6, until: now + 300 + Math.random() * 300 });
  }
  /** The bang itself. A character only falls apart when the kill has really worked. */
  function bang(x, y) {
    const now = performance.now();
    play('shot');
    gun.aim = { x, y };
    if (calm.matches) return wake();
    gun.x = gunGoal();
    gun.kick = now;
    gun.tracer = { x, y, until: now + 70 };
    shake = now + 130;
    pieces.push({ x: gun.x, y: view.h - view.bar - 60, s: 7, color: '#ffd35c', vx: -gun.face * (160 + Math.random() * 120), vy: -420, floor: view.h, until: now + 700 });
    wake();
  }
  const chest = (a) => [a.goal, Math.round(a.feet - a.h * 0.6)];
  function rise(text, a, color) {
    floats.push({ text, x: Math.max(110, Math.min(view.w - 110, a.goal)), y: a.feet - a.h * 0.5, dot: view.phone ? 3 : 4, color, climb: a.h * 0.4, until: performance.now() + 1500 });
  }
  function fallApart(key, text, sound, alone = true) {
    const a = actors.get(key);
    if (!a || a.goal === undefined) return;
    const now = performance.now();
    play(sound || 'fall');
    if (!calm.matches) {
      for (const [bx, by, bw, bh, color] of sprite(a.kind, a.look, 0, false, a.turned).blocks) {
        for (let y = 0; y < bh; y += 2) {
          for (let x = 0; x < bw; x += 2) {
            pieces.push({
              x: a.goal - a.w / 2 + (bx + x) * a.scale, y: a.feet - a.h + (by + y) * a.scale, s: a.scale * 2, color,
              vx: (Math.random() - 0.5) * 460, vy: -Math.random() * 420, floor: a.feet + 4 - Math.random() * 12, until: now + 600 + Math.random() * 700,
            });
          }
        }
      }
    }
    if (text) rise(text, a, COLOR[a.kind]);
    if (alone) streak = { count: now - streak.at < 2500 ? streak.count + 1 : 1, at: now };
    if (alone && streak.count > 1 && text) floats.push({ text: 'x' + streak.count, x: Math.max(60, Math.min(view.w - 60, a.goal)), y: a.feet - a.h * 0.22, dot: view.phone ? 4 : 6, color: '#ffd35c', climb: a.h * 0.2, until: now + 1100 });
    leave(a);
    wake();
  }
  function sink(key, text) {
    const a = actors.get(key);
    if (!a) return;
    play('dig');
    if (text) rise(text, a, COLOR[a.kind]);
    dropTarget(a);
    if (hover === key) point('');
    if (calm.matches) return actors.delete(key);
    a.sinking = performance.now();
    dust(a.goal, a.feet, '#4b3b34', 16);
    wake();
  }

  stage.addEventListener('pointermove', (event) => {
    if (event.pointerType === 'touch' || event.target.closest('footer, #setup')) return;
    const box = stage.getBoundingClientRect();
    gun.aim = { x: event.clientX - box.left, y: event.clientY - box.top };
    wake();
  });
  // A miss. It harms nobody and leaves a hole for a while.
  stage.addEventListener('click', (event) => {
    if (stopped || event.target.closest('button, a, footer, #setup, header')) return;
    const box = stage.getBoundingClientRect();
    const [x, y] = [Math.round(event.clientX - box.left), Math.round(event.clientY - box.top)];
    bang(x, y);
    if (calm.matches) return;
    if (y < view.h - view.bar - view.gunRoom) holes = [...holes.slice(-11), { x, y }];
    dust(x, y, '#8a88a8', 5);
  });

  // --- what you see around the stage

  function count(name) {
    if (name === 'servers') return servers.length;
    if (name === 'junk') return junk.items.length;
    return extras ? extras.caches.length : 0;
  }
  function setButton(node, text, isArmed) {
    node.hidden = !text;
    if (!text) return;
    node.textContent = text;
    node.classList.toggle('armed', Boolean(isArmed));
  }

  function renderGoal() {
    const parts = [];
    let [big, small] = ['', ''];
    if (scene === 'servers') {
      const list = zombies();
      parts.push(...list.map((s) => ['zombie', s.ram]), ['won', score.ram]);
      const back = score.ram ? 'You have ' + size(score.ram) + ' back. ' : '';
      if (!loaded) [big, small] = ['looking', 'Looking for dev servers.'];
      else if (list.length) [big, small] = [size(sum(list, 'ram')), 'of RAM is held by ' + plural(list.length, 'forgotten server.', 'forgotten servers.')];
      else [big, small] = ['all clear', back + (servers.length ? 'The ' + (servers.length === 1 ? 'one' : servers.length) + ' left may still be in use.' : 'No dev servers running. Your laptop is clean.')];
      if (waiting > 0) small += ' ' + waiting + ' more ' + (waiting === 1 ? 'is' : 'are') + ' coming.';
    } else if (scene === 'junk') {
      const list = junk.items;
      parts.push(...list.map((j) => ['junk', j.size]), ...junk.graves.map((g) => ['grave', g.size]), ['won', won.junk]);
      const back = won.junk ? 'You have ' + size(won.junk) + ' back. ' : '';
      if (junk.scanning) [big, small] = ['looking', 'Looked in ' + plural(junk.folders || 0, 'folder', 'folders') + ', found ' + list.length + ' so far.'];
      else if (list.length) [big, small] = [size(sum(list, 'size')), 'of old junk in ' + plural(list.length, 'project.', 'projects.') + (list.length > 8 ? ' Here are the 8 biggest.' : '')];
      else if (junk.graves.length) [big, small] = [size(sum(junk.graves, 'size')), 'is buried. Empty the graveyard to get it back.'];
      else [big, small] = ['all clear', junk.warning || (back || 'Nothing here that is safe to bury. ') + (junk.small ? 'Skipped ' + junk.small + ' under 1 MB.' : '')];
    } else {
      const list = extras ? extras.caches : [];
      parts.push(...list.map((c) => [c.key, c.size]), ['won', won.caches]);
      const back = won.caches ? 'You have ' + size(won.caches) + ' back.' : '';
      if (!extras) [big, small] = ['measuring', 'This can take a minute.'];
      else if (list.length) [big, small] = [size(sum(list, 'size')), 'in ' + plural(list.length, 'download cache.', 'download caches.') + ' All of it can be downloaded again.'];
      else [big, small] = ['all clear', back || 'No npm, pip or Docker cache worth cleaning.'];
    }
    if (stopped) big = 'stopped';
    const setup = scene === 'junk' && !$('setup').hidden;
    $('goal').hidden = setup;
    $('other').hidden = scene !== 'junk' || !junk.folder || junk.scanning;
    writeDots($('goal-size'), big);
    $('goal-text').textContent = small;
    const bars = parts.filter(([, bytes]) => bytes > 0);
    $('meter').hidden = !bars.length;
    while ($('meter').childElementCount > bars.length) $('meter').lastChild.remove();
    while ($('meter').childElementCount < bars.length) $('meter').append(el('i'));
    bars.forEach(([kind, bytes], i) => {
      $('meter').children[i].className = kind;
      $('meter').children[i].style.flexGrow = Math.max(1, Math.round(bytes / 1048576));
    });
  }

  function renderActions() {
    const list = scene === 'servers' ? zombies() : scene === 'junk' && $('setup').hidden && !junk.scanning ? junk.items : [];
    const all = armed.id === 'all';
    if (scene === 'junk' && junk.scanning) setButton($('all'), 'Cancel');
    else if (list.length < 2 || stopped) setButton($('all'), '');
    else if (scene === 'servers') setButton($('all'), all ? 'Sure? Nuke ' + list.length : 'Nuke all zombies', all);
    else setButton($('all'), busy.has('all') ? 'Burying' : all ? 'Sure? Bury ' + list.length : 'Bury all ' + list.length, all);
    const graves = scene === 'junk' && $('setup').hidden && !junk.scanning ? junk.graves : [];
    const total = size(sum(graves, 'size'));
    $('open-list').hidden = !$('list').hidden || (scene === 'junk' && !junk.folder);
    setButton($('empty'), !graves.length || stopped ? '' : busy.has('empty') && busy.sure ? 'Deleting' : armed.id === 'empty' ? 'Delete ' + (view.phone ? '' : total + ' ') + 'for good' : 'Empty ' + (view.phone ? '' : 'graveyard, ') + total, armed.id === 'empty');
  }

  function renderTop() {
    $('demo').hidden = !demo;
    for (const node of document.querySelectorAll('nav button')) {
      const name = node.dataset.scene;
      const n = count(name);
      node.setAttribute('aria-pressed', String(name === scene));
      node.textContent = { servers: 'Servers', junk: 'Junk', caches: 'Caches' }[name] + (n ? ' ' + n : '');
    }
    const any = score.kills || score.disk;
    $('score').hidden = !any;
    if (!any) return;
    const more = [score.ram ? size(score.ram) + ' RAM' : '', score.disk ? size(score.disk) + ' disk' : ''].filter(Boolean);
    $('score').replaceChildren(el('b', '', score.kills + ' dead'), el('span', 'more', more.length ? ', ' + more.join(', ') + ' back' : ''));
    $('score').setAttribute('aria-label', 'Score card: ' + $('score').textContent);
    $('score').title = 'Open the score card';
    $('score').classList.toggle('shine', loaded && !zombies().length && scene === 'servers');
  }

  // --- the list: the same things as on the stage, with every detail

  function listRow(kind, name, why, bytes, node) {
    const li = el('li', kind);
    const title = el('span', 'name', name);
    title.title = name;
    li.append(title, el('span', 'num', bytes ? size(bytes) : ''));
    if (node) li.append(node);
    const more = el('div', 'why');
    more.append(...why.filter(Boolean).map((line) => (typeof line === 'string' ? el('p', '', line) : line)));
    if (more.childElementCount) li.append(more);
    return li;
  }
  function action(id, text, label, onClick) {
    const isArmed = armed.id === id;
    const words = busy.has(id) ? 'Wait' : isArmed ? 'Click again' : text;
    const node = button(words, words + ', ' + label, onClick, 'quiet' + (isArmed ? ' armed' : ''));
    node.dataset.id = id;
    // aria-disabled instead of disabled, so the keyboard focus is not lost.
    node.setAttribute('aria-disabled', String(busy.has(id)));
    return node;
  }
  function block(title, rows, className) {
    const ul = el('ul', className);
    ul.append(...rows);
    return title ? [el('h3', '', title), ul] : [ul];
  }

  function renderList() {
    if ($('list').hidden) return;
    const parts = [];
    $('list-title').textContent = { servers: 'Dev servers', junk: 'Junk in your projects', caches: 'Download caches' }[scene];
    if (scene === 'servers') {
      if (!servers.length && !dead.length) parts.push(el('p', '', 'No dev servers running. Your laptop is clean.'));
      for (const [state, title] of [['zombie', 'Forgotten, one click'], ['infected', 'Not sure, two clicks'], ['human', 'In use, two clicks']]) {
        const rows = servers.filter((s) => s.state === state).map((s) => {
          const links = el('p');
          s.ports.forEach((port, i) => {
            const a = el('a', '', 'localhost:' + port);
            Object.assign(a, { href: 'http://localhost:' + port, target: '_blank', rel: 'noreferrer noopener' });
            links.append(i ? ' ' : '', a);
          });
          return listRow(state, s.name, [links, 'Up for ' + age(s.age) + '. ' + s.why + '.'], s.ram, action(s.key, 'Shoot', s.name, () => act(s.key)));
        });
        if (rows.length) parts.push(...block(title, rows));
      }
      if (dead.length) {
        parts.push(...block('Shot', dead.map((g) => listRow('grave', g.name, ['Was on ' + portsOf(g) + '.', g.canRevive ? '' : 'Not started from a package script, so start it yourself.'], 0,
          g.canRevive ? action(g.key, 'Bring it back', g.name, () => revive(g)) : null))));
      }
      if (extras && extras.apps.length) {
        parts.push(...block('Apps using the most RAM', extras.apps.map((a) => listRow('', a.name, [], a.ram)), 'apps'));
        parts.push(el('p', '', 'Only to look at. Close them yourself if you want the RAM back.'));
      }
    } else if (scene === 'junk') {
      if (!junk.items.length && !junk.graves.length) parts.push(el('p', '', junk.folder ? 'Nothing here that is safe to bury.' : 'Pick a folder first.'));
      parts.push(...block('', junk.items.map((j) => listRow('junk', j.path, ['Not touched for ' + j.days + ' days'], j.size, action(j.key, 'Bury', j.path, () => act(j.key))))));
      if (junk.graves.length) {
        parts.push(...block('Graveyard', junk.graves.map((g) => listRow('grave', g.path, [g.canUndo ? '' : 'Cannot be put back'], g.size, g.canUndo ? action(g.key, 'Undo', g.path, () => act(g.key)) : null))));
        parts.push(el('p', '', 'Buried folders still take up space. Emptying the graveyard frees it and has no undo.'));
      }
      if (junk.left.length) {
        const old = $('rows').querySelector('details');
        const more = el('details');
        more.open = Boolean(old && old.open);
        more.append(el('summary', '', 'Left alone (' + junk.leftCount + ')'), ...block('', junk.left.map((l) => { const li = el('li', '', l.path); li.append(el('span', 'why', l.reason)); return li; }), 'left'));
        parts.push(more);
      }
    } else {
      parts.push(el('p', '', "Cleaned with the tool's own command. There is no undo, but everything can be downloaded again."));
      parts.push(...block('', (extras ? extras.caches : []).map((c) => listRow(c.key, c.name, [c.note], c.size, action(c.key, 'Clean', c.name, () => act(c.key))))));
    }
    const rows = $('rows');
    const [top, active] = [rows.scrollTop, document.activeElement];
    const id = rows.contains(active) && (active.dataset.id || active.href || active.tagName);
    rows.replaceChildren(...parts);
    rows.scrollTop = top;
    if (id) { // the list was drawn again, so give the keyboard its place back
      const same = [...rows.querySelectorAll('button, a, summary')].find((node) => (node.dataset.id || node.href || node.tagName) === id);
      if (!same) focusedAt = performance.now(); // the focus is on something else now, so wait a moment
      (same || rows.querySelector('button') || $('list-title')).focus({ preventScroll: true });
    }
    settle();
  }

  const safeButton = () => ($('open-list').hidden ? document.querySelector('nav [aria-pressed=true]') : $('open-list'));
  function render() {
    const focused = document.activeElement;
    renderTop();
    renderActions();
    renderList();
    sync();
    renderGoal();
    showInfo();
    if (focused.matches('button') && focused.isConnected && !focused.getClientRects().length && !$('card').open) safeButton().focus({ preventScroll: true });
    if (stopped) for (const node of document.querySelectorAll('button, input')) node.disabled = true;
  }

  // --- moving around

  const HELLO = {
    servers: () => (zombies().length ? 'Click a green zombie to shoot it.' + (servers.length > zombies().length ? ' The ones behind take two clicks.' : '')
      : servers.length ? 'The ones here may still be in use, so they take two clicks.' : 'No dev servers running. Your laptop is clean.'),
    junk: () => (!junk.folder || !$('setup').hidden ? 'Looking deletes nothing.' : junk.items.length ? 'Shoot junk to bury it. You can undo until you empty the graveyard.' : 'Nothing here that is safe to bury.'),
    caches: () => (!extras ? 'Measuring your download caches.' : extras.caches.length ? 'Shoot a cache to clean it. No undo, but it can all be downloaded again.' : 'No npm, pip or Docker cache worth cleaning.'),
  };
  function go(name) {
    if (name === scene || stopped) return;
    disarm();
    scene = name;
    for (const a of [...actors.values()]) leave(a);
    seats = { front: [], back: [] };
    pieces = [];
    floats = [];
    $('setup').hidden = scene !== 'junk' || Boolean(junk.folder);
    play('tick');
    resize(true);
    render();
    say(HELLO[scene]());
  }
  for (const node of document.querySelectorAll('nav button')) node.addEventListener('click', () => go(node.dataset.scene));

  function showList(open) {
    $('list').hidden = !open;
    $('open-list').setAttribute('aria-expanded', String(open));
    render();
    resize();
    (open ? $('list-title') : $('open-list')).focus();
  }
  $('open-list').addEventListener('click', () => showList(true));
  $('close-list').addEventListener('click', () => showList(false));
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape' && !$('list').hidden && !$('card').open) showList(false); });

  async function refresh() {
    clearTimeout(timer);
    if (stopped) return;
    try {
      const answer = await api('/api/list');
      // A server being shot stays on screen until its shot has an answer.
      const inWork = servers.filter((s) => busy.has(s.key) && !answer.servers.some((next) => next.key === s.key));
      const before = servers.find((s) => s.key === armed.id);
      servers = [...answer.servers, ...inWork];
      dead = answer.graves;
      ({ demo, pollMs } = answer);
      const after = servers.find((s) => s.key === armed.id);
      if (before && (!after || after.state !== before.state)) disarm();
      const first = !loaded;
      loaded = true;
      render();
      if (first && scene === 'servers') say(HELLO.servers());
    } catch (error) {
      trouble(error);
    }
    if (!stopped && !document.hidden) timer = setTimeout(refresh, pollMs);
  }
  function stop() {
    if (stopped) return;
    disarm();
    stopped = true;
    document.body.classList.add('stopped');
    render();
    say('kill -9mm has stopped. Start it again in your terminal.');
    wake();
  }
  /** Runs one request for one thing, and never two for the same thing. */
  async function step(id, work) {
    if (busy.has(id) || stopped) return;
    busy.add(id);
    render();
    try {
      await work();
    } catch (error) {
      trouble(error);
    } finally {
      busy.delete(id);
      render();
    }
  }
  /** One click on a character or on its button in the list. */
  function act(key) {
    if (busy.has(key) || busy.has('all') || stopped) return;
    if (servers.some((s) => s.key === key)) shoot(key);
    else if (junk.items.some((j) => j.key === key)) bury(key);
    else if (junk.graves.some((g) => g.key === key)) unbury(key);
    else if (extras && extras.caches.some((c) => c.key === key)) clean(key);
  }
  function bangAt(key) {
    const a = actors.get(key);
    if (a) bang(...chest(a));
    else play('shot');
  }

  // --- servers

  async function shoot(key) {
    const s = servers.find((server) => server.key === key);
    if (s.state !== 'zombie' && armed.id !== key) {
      arm(key, 4);
      say(s.name + (s.state === 'human' ? ' is in use right now.' : ' might still be needed.') + ' Click again to shoot it anyway.');
      return render();
    }
    disarm();
    bangAt(key);
    await step(key, () => fire(s, s.state === 'zombie' ? '' : s.state));
    const told = $('news').textContent;
    await refresh();
    const grave = dead.find((g) => g.key === key && g.canRevive);
    if (grave && $('news').textContent === told) say(told, { label: 'Bring it back', run: () => revive(grave) });
  }
  async function fire(s, confirm, blast) {
    const [answer] = await Promise.all([api('/api/shoot', { key: s.key, confirm }), blast]);
    if (answer.result === 'killed' || answer.result === 'gone') {
      fallApart(s.key, answer.result === 'killed' ? '+' + size(answer.ram) : '', 'fall', !blast);
      servers = servers.filter((server) => server.key !== s.key);
    }
    if (answer.result === 'confirm') s.state = answer.state;
    say(answer.message, { bad: answer.result === 'alive' });
    return answer;
  }
  async function revive(grave) {
    say('Starting ' + grave.name + ' again.');
    play('back');
    await step(grave.key, async () => {
      const answer = await api('/api/revive', { key: grave.key });
      say(answer.message, { bad: answer.result === 'failed' });
    });
    refresh();
  }
  async function nuke() {
    const targets = zombies().filter((s) => !busy.has(s.key));
    if (armed.id !== 'all') {
      arm('all', 8);
      armed.keys = targets.map((s) => s.key);
      say('This shoots ' + targets.map((s) => s.name).join(', ') + '. Sure?');
      return render();
    }
    // Only the ones that were named in the first click.
    const named = targets.filter((s) => armed.keys.includes(s.key));
    disarm();
    play('bomb');
    if (!calm.matches) bomb = { at: performance.now() };
    wake();
    const blast = wait(calm.matches ? 0 : 600);
    let killed = 0;
    let ram = 0;
    await Promise.all(named.map((s) => step(s.key, async () => {
      const answer = await fire(s, '', blast); // no confirm, so a server that came into use is left alone
      if (answer.result === 'killed') { killed++; ram += answer.ram; }
    })));
    if (stopped) return;
    say(killed === named.length ? plural(killed, 'zombie', 'zombies') + ' dead. ' + size(ram) + ' of RAM is back.'
      : 'Shot ' + killed + ' of ' + named.length + '. The rest is still in the list.', { bad: killed !== named.length });
    refresh();
  }

  // --- junk

  async function loadJunk() {
    junk = await api('/api/junk');
    if (!$('suggestions').childElementCount) {
      $('suggestions').append(...junk.suggestions.map((folder) => {
        const node = button('', 'Scan ' + folder, () => { $('folder').value = folder; scan(); }, 'quiet');
        node.append(el('span', '', folder), el('i', '', 'Scan'));
        return node;
      }));
      if (junk.suggestions.length) $('folder-label').textContent = 'Or another folder';
    }
  }
  async function scan() {
    if (stopped || junk.scanning || busy.has('scan')) return;
    busy.add('scan');
    disarm();
    $('scan-news').textContent = '';
    try {
      await api('/api/scan', { folder: $('folder').value });
      won.junk = 0;
      $('setup').hidden = true;
      junk = { ...junk, scanning: true, items: [], graves: [], left: [], folders: 0 };
      render();
      say('Looking. Nothing is deleted.');
      do {
        await wait(demo ? 700 : 300);
        await loadJunk();
        render();
      } while (junk.scanning && !stopped);
      if (scene !== 'junk') return;
      say(junk.warning || (junk.stopped ? 'Stopped early. ' : '') + HELLO.junk(), { bad: Boolean(junk.warning) });
    } catch (error) {
      if (!error.told) return stop();
      $('setup').hidden = scene !== 'junk';
      $('scan-news').textContent = error.message;
      render();
    } finally {
      busy.delete('scan');
    }
  }
  $('setup').addEventListener('submit', (event) => {
    event.preventDefault();
    scan();
  });
  $('other').addEventListener('click', () => {
    $('setup').hidden = false;
    render();
    say(HELLO.junk());
    $('folder').focus();
  });

  async function buryOne(item, alone) {
    bangAt(item.key);
    const answer = await api('/api/bury', { key: item.key, confirm: true });
    if (answer.result === 'buried') sink(item.key, alone ? 'buried' : '');
    await loadJunk();
    const grave = junk.graves.find((g) => g.path === item.path);
    say(answer.message, { bad: answer.result !== 'buried', ...(answer.result === 'buried' && grave && { label: 'Undo', run: () => unbury(grave.key) }) });
    return answer;
  }
  async function bury(key) {
    const item = junk.items.find((j) => j.key === key);
    if (armed.id !== key) {
      return step(key, async () => {
        const answer = await api('/api/bury', { key });
        arm(key, 8);
        say(answer.message);
      });
    }
    disarm();
    await step(key, () => buryOne(item, true));
  }
  async function buryAll() {
    const items = [...junk.items];
    if (armed.id !== 'all') {
      arm('all', 8);
      say('This buries ' + plural(items.length, 'folder', 'folders') + ', ' + size(sum(items, 'size')) + '. You can undo each one. Click again to do it.');
      return render();
    }
    disarm();
    await step('all', async () => {
      let done = 0;
      for (const item of items) {
        if ((await buryOne(item)).result === 'buried') done++;
        render();
      }
      say('Buried ' + done + ' of ' + items.length + '. The space comes back when you empty the graveyard.', { bad: done !== items.length });
    });
  }
  async function unbury(key) {
    play('dig');
    await step(key, async () => {
      const answer = await api('/api/unbury', { key });
      await loadJunk();
      say(answer.message, { bad: answer.result !== 'unburied' });
    });
  }
  $('empty').addEventListener('click', async () => {
    if (busy.has('empty') || stopped) return;
    const sure = armed.id === 'empty';
    busy.sure = sure;
    disarm();
    await step('empty', async () => {
      const answer = await api('/api/empty', { confirm: sure });
      if (!sure) { arm('empty', 8); return say(answer.message); }
      won.junk += answer.freed || 0;
      if (answer.freed) {
        play('free');
        floats.push({ text: '+' + size(answer.freed), x: view.w / 2, y: view.back - 60, dot: view.phone ? 5 : 8, color: '#bff0a8', climb: 60, until: performance.now() + 1500 });
      }
      await loadJunk();
      say(answer.message, { bad: answer.result === 'failed' });
    });
  });
  $('all').addEventListener('click', async () => {
    if (stopped || busy.has('all')) return;
    if (scene === 'servers') return nuke();
    if (!junk.scanning) return buryAll();
    try { await api('/api/scan', { cancel: true }); } catch (error) { trouble(error); }
  });

  // --- caches

  async function loadExtras() {
    extras = await api('/api/extras');
    if (scene === 'caches') say(HELLO.caches());
  }
  async function clean(key) {
    const sure = armed.id === key;
    disarm();
    if (sure) bangAt(key);
    await step(key, async () => {
      if (sure) say('Cleaning. This can take a minute.');
      const answer = await api('/api/clean', { key, confirm: sure });
      if (!sure) { arm(key, 8); return say(answer.message); }
      if (answer.freed) {
        won.caches += answer.freed;
        fallApart(key, '+' + size(answer.freed), 'splat');
        play('free');
      }
      extras = await api('/api/extras');
      say(answer.message, { bad: answer.result === 'failed' || answer.result === 'left' });
    });
  }

  // --- score card: the street, your numbers and no names

  function drawCard() {
    const card = $('card-image');
    drawPlace(card, 'servers', 6, 470, 530, 0);
    const c = card.getContext('2d');
    c.imageSmoothingEnabled = false;
    // Three of them, lying on the road.
    [['zombie', 1, 560, 6], ['junk', 0, 760, 6], ['zombie', 4, 972, 6]].forEach(([kind, look, x, s]) => {
      const { image } = sprite(kind, look, 0);
      c.save();
      c.translate(x, 645);
      c.rotate(-Math.PI / 2);
      c.drawImage(image, 0, -image.width * s * 0.5, image.width * s, image.height * s);
      c.restore();
    });
    const won = [score.ram || !score.disk ? size(score.ram) + ' RAM back' : '', score.disk ? size(score.disk) + ' disk back' : ''].filter(Boolean);
    const lines = [[score.kills + ' dead', 64, 17, '#bff0a8'], ...won.map((text, i) => [text, 246 + i * 70, 6, '#f3efe2']), ['i cleaned my laptop with a gun', 254 + won.length * 70, 4, '#ffd35c'], ['npx kill-9mm', 606, 4, '#f3efe2']];
    for (const [text, y, dot, color] of lines) paintDots(c, text, 60, y, dot, color, INK);
    if (demo) paintDots(c, 'demo', 1090, 24, 3, '#c7a4ff', INK);
    card.setAttribute('aria-label', lines.map(([text]) => text).join(', '));
  }
  $('score').addEventListener('click', () => {
    drawCard();
    $('card').showModal();
  });
  $('close-card').addEventListener('click', () => $('card').close());
  $('save-card').addEventListener('click', () => {
    $('card-image').toBlob((blob) => {
      const a = el('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'kill-9mm-score.png';
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      $('card').close();
      say('Saved kill-9mm-score.png. It shows your numbers and no project names.');
    });
  });

  // --- start

  function drawSound() {
    const space = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(space, 'svg');
    const shape = document.createElementNS(space, 'path');
    svg.setAttribute('viewBox', '0 0 12 12');
    svg.setAttribute('shape-rendering', 'crispEdges');
    shape.setAttribute('d', 'M0 4h2v4H0zM2 3h1v6H2zM3 2h1v8H3zM4 1h2v10H4z' + (soundOn ? 'M7 4h1v4H7zM9 2h1v2H9zM10 4h1v4h-1zM9 8h1v2H9z' : 'M7 4h1v1H7zM8 5h1v2H8zM7 7h1v1H7zM9 4h1v1H9zM9 7h1v1H9z'));
    svg.append(shape);
    $('sound').replaceChildren(el('span', 'hide', soundOn ? 'Sound on' : 'Sound off'), svg);
    $('sound').title = soundOn ? 'Sound on' : 'Sound off';
    $('sound').setAttribute('aria-pressed', String(soundOn));
  }
  $('sound').addEventListener('click', () => {
    soundOn = !soundOn;
    drawSound();
    play('aim');
  });
  window.addEventListener('resize', () => resize());
  document.addEventListener('visibilitychange', () => {
    clearTimeout(timer);
    running = false;
    if (document.hidden) return;
    wake();
    refresh();
  });
  writeDots($('title'), 'kill -9mm');
  writeDots($('setup-title'), 'pick a folder');
  drawSound();
  resize(true);
  render();
  refresh();
  loadJunk().then(render, trouble);
  loadExtras().then(render, trouble);
}

// ---------------------------------------------------------------------------------------------
// 10. Command line
// ---------------------------------------------------------------------------------------------

const HELP = `kill -9mm ${VERSION}: find forgotten dev servers and old project junk, and shoot them.

  kill-9mm                  open the game in your browser
  kill-9mm --list           print the servers and kill nothing
  kill-9mm --junk <folder>  print old project junk and delete nothing
  kill-9mm --demo           play with fake servers and fake junk
  kill-9mm --no-open        print the link, but don't open the browser
  kill-9mm --help           show this
  kill-9mm --version        show the version`;

const STATE_WORDS = { zombie: 'forgotten', infected: 'not sure', human: 'in use' };

const table = (rows) => {
  const widths = rows[0].map((_, i) => Math.max(...rows.map((row) => row[i].length)));
  return rows.map((row) => row.map((cell, i) => cell.padEnd(widths[i])).join('   ').trimEnd()).join('\n');
};

export function formatList(servers) {
  if (!servers.length) return 'No dev servers running. Your laptop is clean.';
  const age = (s) => (s < HOUR ? `${Math.floor(s / 60)}m` : s < 2 * DAY ? `${Math.floor(s / HOUR)}h` : `${Math.floor(s / DAY)}d`);
  const cut = (name) => ([...name].length > 32 ? `${[...name].slice(0, 29).join('')}...` : name);
  return table([['PORT', 'PROJECT', 'RAM', 'AGE', 'STATE', 'LINK'], ...servers.map((s) => [
    s.ports.join(', '), cut(s.name), sizeText(s.ram), age(s.age), STATE_WORDS[s.state], `http://localhost:${s.port}`,
  ])]);
}

export function formatJunk({ folder, items, left, leftCount, small, warning }) {
  const total = items.reduce((sum, item) => sum + item.size, 0);
  const lines = [items.length
    ? `${table([['SIZE', 'UNTOUCHED', 'FOLDER'], ...items.map((i) => [sizeText(i.size), `${i.days} days`, i.path])])}\n\n${sizeText(total)} of old junk in ${folder}`
    : `No old junk found in ${folder}`];
  if (small) lines.push(`Skipped ${small} under 1 MB.`);
  if (left.length) lines.push(`Left alone (${leftCount}):\n${left.map((l) => `  ${l.path}\n      ${l.reason}`).join('\n')}`);
  if (warning) lines.push(warning);
  lines.push('Nothing was deleted.');
  return lines.join('\n\n');
}

function openBrowser(url) {
  const [command, args, options] = process.platform === 'darwin' ? ['open', [url], {}]
    : process.platform === 'win32' ? ['cmd.exe', ['/d', '/s', '/c', `"start "" "${url}""`], { windowsVerbatimArguments: true }]
      : ['xdg-open', [url], {}];
  const child = spawn(command, args, { stdio: 'ignore', detached: process.platform !== 'win32', windowsHide: true, ...options });
  child.on('error', () => {}); // the link is already printed
  child.unref();
}

function createRealTool() {
  const score = { kills: 0, ram: 0, disk: 0 };
  return { ...createBackend({ score }), ...createJunk({ score }), ...createExtras({ score }) };
}

async function printJunk(tool, folder) {
  const answer = await tool.scan(folder);
  if (answer.error) throw new Problem(answer.error);
  await tool.finished?.();
  const result = await tool.junk();
  if (result.warning && !result.items.length && !result.left.length) throw new Problem(result.warning);
  console.log(formatJunk(result));
}

async function main(args) {
  const flags = [...args];
  let folder;
  const at = flags.indexOf('--junk');
  if (at >= 0) {
    [folder] = flags.splice(at + 1, 1);
    if (!folder || folder.startsWith('--')) throw new Problem('Say which folder to look in, like this: kill-9mm --junk ~/projects');
  }
  const known = ['--list', '--junk', '--demo', '--no-open', '--help', '-h', '--version', '-v'];
  const unknown = flags.find((flag) => !known.includes(flag));
  if (unknown) throw new Problem(`Unknown option: ${unknown}\n\n${HELP}`);
  if (flags.includes('--help') || flags.includes('-h')) return console.log(HELP);
  if (flags.includes('--version') || flags.includes('-v')) return console.log(VERSION);

  const tool = flags.includes('--demo') ? createDemoBackend() : createRealTool();
  if (folder !== undefined) return printJunk(tool, /^~($|[\\/])/.test(folder) ? folder : path.resolve(folder));
  const { servers } = await tool.list(); // also shows problems, such as a missing command, right away
  if (flags.includes('--list')) return console.log(formatList(servers));

  const { server, token } = createApp(tool);
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}/?t=${token}`;
  console.log(`kill -9mm is running${tool.demo ? ' with fake servers and fake junk' : ''}:\n\n  ${url}\n\nPress Ctrl+C to stop.`);
  if (!flags.includes('--no-open')) openBrowser(url);
  for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => process.exit(0));
}

function isMain() {
  try { return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url); } catch { return false; }
}
if (isMain()) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error instanceof Problem ? error.message : error);
    process.exitCode = 1;
  });
}
