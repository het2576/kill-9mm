// The parsers take text, so all three systems are tested on every machine.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { describe, test } from 'node:test';
import {
  WINDOWS_SCRIPT, folderFromCommand, isServiceCgroup, parseLaunchctl, parseLsof, parsePs, parseSs, parseWindows, splitWindowsArgs,
} from '../kill-9mm.mjs';

describe('macOS and Linux', () => {
  test('ps: owner, RAM, start time, dead processes and paths with spaces', () => {
    const procs = parsePs([
      '    1     0     1     0  13136 Ss   Fri Dec  4 01:14:30 2026     /sbin/launchd',
      ' 4812  4800  4800   501 500000 S+   Mon Dec 28 11:49:10 2026     node /Users/me/My Projects/old portfolio/server.mjs --port 3000',
      ' 4813  4800  4800   501      0 Z+   Mon Dec 28 11:49:10 2026     (node)',
      'garbage',
    ].join('\n'), 501);
    assert.deepEqual([...procs.keys()], [1, 4812]);
    const p = procs.get(4812);
    assert.equal(p.mine, true);
    assert.equal(procs.get(1).mine, false);
    assert.equal(p.ram, 512000000);
    assert.equal(new Date(p.start).getFullYear(), 2026);
    assert.deepEqual(p.argv, ['node', '/Users/me/My Projects/old portfolio/server.mjs', '--port', '3000']);
  });

  test('lsof: listeners, IPv6 and connections', () => {
    const { listeners, busy } = parseLsof(['p4812', 'cnode', 'f12', 'n*:3000', 'TST=LISTEN', 'TQR=0', 'f13', 'n[::1]:3001', 'TST=LISTEN',
      'f14', 'n127.0.0.1:3000->127.0.0.1:53211', 'TST=ESTABLISHED', 'p99', 'cBrave', 'f1', 'n127.0.0.1:53211->127.0.0.1:3000', 'TST=ESTABLISHED'].join('\n'));
    assert.deepEqual(listeners.map((l) => [l.pid, l.port, l.program]), [[4812, 3000, 'node'], [4812, 3001, 'node']]);
    assert.ok(busy.has(3000) && !busy.has(3001));
    assert.deepEqual(parseLsof('').listeners, []);
  });

  test('ss: listeners, shared ports, connections and processes of other users', () => {
    const { listeners, busy } = parseSs([
      'LISTEN 0      511                *:3000             *:*     users:(("node",pid=4812,fd=18))',
      'LISTEN 0      2048       127.0.0.1:8000       0.0.0.0:*     users:(("python3",pid=70,fd=3),("python3",pid=71,fd=3))',
      'LISTEN 0      4096       127.0.0.1:631        0.0.0.0:*',
      'ESTAB  0      0      [::ffff:127.0.0.1]:3000  [::ffff:127.0.0.1]:40112 users:(("node",pid=4812,fd=20))',
    ].join('\n'));
    assert.deepEqual(listeners, [{ pid: 4812, port: 3000 }, { pid: 70, port: 8000 }, { pid: 71, port: 8000 }, { pid: 0, port: 631 }]);
    assert.deepEqual([...busy], [3000]);
  });

  test('launchctl: services count, normal apps do not', () => {
    const pids = parseLaunchctl(['PID\tStatus\tLabel', '-\t0\tcom.apple.SafariHistoryServiceAgent', '812\t0\thomebrew.mxcl.my-api',
      '54816\t0\tapplication.com.microsoft.VSCode.53097619.53097627', '6843\t0\tcom.openssh.ssh-agent'].join('\n'));
    assert.deepEqual([...pids], [812, 6843]);
  });

  test('cgroup: only the last unit in the path counts', () => {
    const user = '0::/user.slice/user-1000.slice/user@1000.service';
    assert.equal(isServiceCgroup('0::/system.slice/my-api.service'), true);
    assert.equal(isServiceCgroup(`${user}/app.slice/my-api.service`), true);
    assert.equal(isServiceCgroup('0::/system.slice/my-api.service/payload'), true);
    assert.equal(isServiceCgroup(`${user}/app.slice/app-org.gnome.Terminal.slice/vte-spawn-1f3c.scope`), false);
    assert.equal(isServiceCgroup(`${user}/app.slice/app-org.kde.konsole@4b2e.service`), false, 'KDE runs each app as a service');
    assert.equal(isServiceCgroup(`${user}/app.slice/app-my-api@autostart.service`), true);
    assert.equal(isServiceCgroup('0::/user.slice/user-1000.slice/session-3.scope'), false);
    assert.equal(isServiceCgroup(user), false);
    assert.equal(isServiceCgroup('12:pids:/x.service\n1:name=systemd:/system.slice/my-api.service\n0::/'), true, 'cgroup v1');
    assert.equal(isServiceCgroup('0::/'), false);
    assert.equal(isServiceCgroup(''), false);
  });
});

describe('Windows', () => {
  test('command lines are split the way Windows does it', () => {
    assert.deepEqual(splitWindowsArgs('"C:\\Program Files\\nodejs\\node.exe"  "D:\\my code\\app\\server.js" --port 3000'),
      ['C:\\Program Files\\nodejs\\node.exe', 'D:\\my code\\app\\server.js', '--port', '3000']);
    assert.deepEqual(splitWindowsArgs('a "b \\"c\\"" "d\\\\" ""'), ['a', 'b "c"', 'd\\', '']);
  });

  test('project folder from the command line', () => {
    const folder = (line) => folderFromCommand(splitWindowsArgs(line));
    assert.equal(folder('"C:\\Program Files\\nodejs\\node.exe" "D:\\my code\\shop\\node_modules\\.bin\\\\..\\vite\\bin\\vite.js"'), 'D:\\my code\\shop');
    assert.equal(folder('node D:\\code\\api\\server.js'), 'D:\\code\\api');
    assert.equal(folder('node --import file:///D:/code/api/node_modules/tsx/dist/loader.mjs src/index.ts'), 'D:\\code\\api');
    assert.equal(folder('node "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js" run dev'), '');
    assert.equal(folder('node C:\\Users\\me\\AppData\\Roaming\\npm\\node_modules\\serve\\build\\main.js'), '');
    assert.equal(folder('node C:\\Users\\me\\AppData\\Local\\npm-cache\\_npx\\ab12\\node_modules\\vite\\bin\\vite.js'), '');
    assert.equal(folder('node server.js'), '');
  });

  test('one result, strange characters and empty lists', () => {
    const one = '\uFEFF{"procs":{"id":10,"pp":4,"n":"node.exe","x":"C:\\\\node.exe","c":"node \\"D:\\\\caf\u00e9 \u5b57\\\\s.js\\" \u0007","m":1000,'
      + '"t":"639025121500000000","s":1,"o":true},"tcp":{"p":10,"l":3000,"s":"Listen"},"services":[]}\r\n';
    const snap = parseWindows(one);
    assert.deepEqual(snap.procs.get(10).argv, ['node', 'D:\\caf\u00e9 \u5b57\\s.js']);
    assert.equal(snap.procs.get(10).name, 'node');
    assert.ok(Math.abs(snap.procs.get(10).start - Date.UTC(2025, 11, 27)) < 400 * 86400000);
    assert.deepEqual(snap.listeners, [{ pid: 10, port: 3000 }]);
    const empty = parseWindows('{"procs":null,"tcp":[],"services":{"value":[1,2],"Count":2}}');
    assert.equal(empty.procs.size, 0);
    assert.deepEqual([...empty.services], [1, 2]);
  });

  test('no answer or a broken answer gives one clear sentence', () => {
    for (const text of ['', '  \r\n', undefined, '{"procs":[', 'Access is denied.']) {
      assert.throws(() => parseWindows(text), /^Error: PowerShell gave (no|an) answer[^\n]*$/);
    }
  });

  test('the script has no double quotes, so it can be passed as one argument', () => {
    assert.ok(!WINDOWS_SCRIPT.includes('"') && !WINDOWS_SCRIPT.includes('\n'));
  });

  // Runs the real script in PowerShell. Only the three commands that ask Windows for data are faked.
  const shell = ['pwsh', process.env.KILL9MM_PWSH].filter(Boolean)
    .findLast((name) => spawnSync(name, ['-NoProfile', '-Command', '1']).status === 0);
  test('the PowerShell script gives what the parser expects', { skip: shell ? false : 'PowerShell is not installed here' }, () => {
    const fake = `
      function Get-CimInstance { param($ClassName, $Filter)
        if ($ClassName -eq 'Win32_Service') { return [pscustomobject]@{ ProcessId = [uint32]900 } }
        $date = [datetime]::new(2026, 12, 28, 10, 0, 0, [DateTimeKind]::Utc)
        [pscustomobject]@{ ProcessId = [uint32]0; ParentProcessId = [uint32]0; Name = 'System Idle Process'; ExecutablePath = $null; CommandLine = $null; WorkingSetSize = [uint64]8192; CreationDate = $null; SessionId = [uint32]0 }
        [pscustomobject]@{ ProcessId = [uint32]$PID; ParentProcessId = [uint32]1; Name = 'powershell.exe'; ExecutablePath = 'x'; CommandLine = 'x'; WorkingSetSize = [uint64]1; CreationDate = $date; SessionId = [uint32]1 }
        [pscustomobject]@{ ProcessId = [uint32]700001; ParentProcessId = [uint32]1; Name = 'node.exe'; ExecutablePath = 'C:\\node.exe'; CommandLine = 'node "D:\\caf\u00e9 app\\s.js"'; WorkingSetSize = [uint64]512000000; CreationDate = $date; SessionId = [uint32]1 }
        [pscustomobject]@{ ProcessId = [uint32]700002; ParentProcessId = [uint32]1; Name = 'node.exe'; ExecutablePath = $null; CommandLine = $null; WorkingSetSize = [uint64]5; CreationDate = $date; SessionId = [uint32]0 }
        [pscustomobject]@{ ProcessId = [uint32]700003; ParentProcessId = [uint32]1; Name = 'python3.12.exe'; ExecutablePath = $null; CommandLine = $null; WorkingSetSize = [uint64]5; CreationDate = $date; SessionId = [uint32]0 }
      }
      function Invoke-CimMethod { param($InputObject, $MethodName)
        if ($InputObject.ProcessId -eq 700003) { throw 'Access denied' }
        if ($InputObject.ProcessId -eq 700002) { return [pscustomobject]@{ Sid = $null } }
        [pscustomobject]@{ Sid = 'S-1-5-21-1' }
      }
      function Get-NetTCPConnection { param($State, $ErrorAction)
        [pscustomobject]@{ OwningProcess = [uint32]700001; LocalPort = [uint16]3000; State = 'Listen' }
        [pscustomobject]@{ OwningProcess = [uint32]700001; LocalPort = [uint16]3000; State = 'Established' }
      }`;
    const result = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-Command', `${fake}\n${WINDOWS_SCRIPT}`], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const snap = parseWindows(result.stdout);
    const p = snap.procs.get(700001);
    assert.equal(p.mine, true);
    assert.equal(p.start, Date.UTC(2026, 11, 28, 10));
    assert.equal(p.ram, 512000000);
    assert.deepEqual(p.argv, ['node', 'D:\\caf\u00e9 app\\s.js']);
    assert.equal(snap.procs.get(700002).mine, false, 'no owner means not mine');
    assert.equal(snap.procs.get(700003).mine, false, 'an error means not mine');
    assert.deepEqual([...snap.services], [900]);
    assert.deepEqual(snap.listeners, [{ pid: 700001, port: 3000 }]);
    assert.ok(snap.busy.has(3000));
  });
});
