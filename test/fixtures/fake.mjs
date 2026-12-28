// Builds fake process lists for macOS, Linux and Windows. No real process is involved.
import { parsePs, parseWindows, prepare } from '../../kill-9mm.mjs';

export const NOW = Date.UTC(2026, 11, 28, 12);
export const HOME = '/Users/me';
const TOOL_PID = 90;

/** Rows: { pid, ppid, cmd, hours, mine, name, pgid }. The tool itself is always 90, in a shell (80) in a terminal (70). */
export function fakeUnix(rows, { listen = {}, busy = [], services = [], cwds = {}, platform = 'darwin' } = {}) {
  const all = [
    { pid: 1, ppid: 0, cmd: platform === 'darwin' ? '/sbin/launchd' : '/sbin/init', mine: false },
    { pid: 70, ppid: 1, cmd: '/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal' },
    { pid: 80, ppid: 70, cmd: '-zsh' },
    { pid: TOOL_PID, ppid: 80, cmd: 'node /usr/local/bin/kill-9mm' },
    ...rows,
  ];
  const text = all.map((r) => {
    const date = new Date(NOW - (r.hours ?? 1) * 3600000).toString().split(' ');
    const lstart = `${date[0]} ${date[1]} ${date[2]} ${date[4]} ${date[3]}`;
    return `${r.pid} ${r.ppid ?? 80} ${r.pgid ?? r.pid} ${r.mine === false ? 0 : 501} ${r.kb ?? 1000} S ${lstart} ${r.cmd}`;
  }).join('\n');
  const procs = parsePs(text, 501);
  for (const r of rows) if (r.name) procs.get(r.pid).name = r.name;
  return prepare({
    procs, busy: new Set(busy), services: new Set(services),
    listeners: Object.entries(listen).map(([port, pid]) => ({ port: Number(port), pid })),
    cwds: new Map(Object.entries(cwds).map(([pid, dir]) => [Number(pid), dir])),
  }, { platform, self: TOOL_PID, home: HOME });
}

/** Rows: { pid, ppid, exe, cmd, hours, session, mine }. */
export function fakeWindows(rows, { listen = {}, busy = [], services = [] } = {}) {
  const all = [
    { pid: 60, ppid: 4, exe: 'explorer.exe', hours: 99 },
    { pid: 70, ppid: 60, exe: 'WindowsTerminal.exe', hours: 98 },
    { pid: 80, ppid: 70, exe: 'pwsh.exe', hours: 97 },
    { pid: TOOL_PID, ppid: 80, exe: 'node.exe', cmd: 'node C:\\x\\kill-9mm.mjs', hours: 0.1 },
    ...rows,
  ];
  const json = JSON.stringify({
    procs: all.map((r) => ({
      id: r.pid, pp: r.ppid ?? 80, n: r.exe ?? 'node.exe', x: null, c: r.cmd ?? r.exe, m: 1000,
      t: String(BigInt(Math.round(NOW - (r.hours ?? 1) * 3600000)) * 10000n + 621355968000000000n), s: r.session ?? 1, o: r.mine ?? true,
    })),
    tcp: [...Object.entries(listen).map(([port, pid]) => ({ p: pid, l: Number(port), s: 'Listen' })), ...busy.map((port) => ({ p: 1, l: port, s: 'Established' }))],
    services,
  });
  return prepare(parseWindows(json), { platform: 'win32', self: TOOL_PID, home: 'C:\\Users\\me' });
}
