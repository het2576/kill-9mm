# kill -9mm

[![tests](https://github.com/het2576/kill-9mm/actions/workflows/test.yml/badge.svg)](https://github.com/het2576/kill-9mm/actions/workflows/test.yml)

Find forgotten dev servers and old project junk, and shoot them like zombies to get your RAM, ports and disk space back.

![Three pixel zombies with project names get shot one by one, then a bomb clears the last two and the RAM is back](https://raw.githubusercontent.com/het2576/kill-9mm/main/docs/demo.gif)

```bash
npx kill-9mm
```

Works on Windows, macOS and Linux with Node 22.14 or newer.

## What is it?

A small tool for your own computer, with a game as its screen.

You start a dev server, close the terminal, and sometimes the server keeps running. After a few weeks there are several of them, holding RAM and ports. The same happens on your disk: every old project still has its own `node_modules`.

kill -9mm finds these and shows each one as a zombie with the project's name on it. You shoot the ones you don't need.

## What does it do?

- **Servers:** shows the dev servers running right now, with their port and RAM. Shooting one stops it and frees both.
- **Junk:** finds `node_modules` and build caches in projects you haven't touched for 30 days. Shooting one buries it. You can undo that until you empty the graveyard, which is when the space comes back.
- **Caches:** shows how much space the npm, pip and Docker caches take, and cleans them if you want.

## How do I use it?

1. Run `npx kill-9mm`. A page opens in your browser. The link is printed in the terminal too.
2. Click a green zombie to shoot it. Anything that may still be in use takes two clicks.
3. Shot the wrong one? If you started it with an npm, pnpm, yarn or bun script, one click brings it back.
4. Open "Junk" and choose the folder where you keep your projects, or open "Caches".
5. Press Ctrl+C in the terminal when you're done.

Want to look first? `npx kill-9mm --demo` has fake servers and fake junk, so nothing real can be shot.

Use it often? Run `npm install -g kill-9mm` once, then just `kill-9mm`.

## How does it work?

1. It asks your system which programs are listening on a port, with `ps` and `lsof` on macOS and Linux (or `ss`), and PowerShell on Windows.
2. It keeps only dev servers, and works out which project each one belongs to. Databases, editors and system programs are hidden.
3. It checks who started each server, how long it has run and whether anything is connected to it. That decides if it is forgotten, in use or not sure.
4. When you shoot one, it checks again that it is still the same process. On macOS and Linux it asks the server to stop, and forces it if it's still there after 2 seconds. On Windows it forces it right away.

These are the exact rules:

**Servers.** The first match wins.

| It looks like | When | Clicks to kill |
|---|---|---|
| A person: in use | Something is connected to its port right now | 2 |
| Yellow zombie: not sure | It runs as a background service (launchd, systemd, a Windows service, pm2) | 2 |
| Green zombie: forgotten | Whatever started it is gone, or it has run for more than 3 hours with nobody connected | 1 |
| Yellow zombie: not sure | Anything else | 2 |

A bigger zombie uses more RAM. "Nuke" only kills green ones, and it shows you their names first.

**Junk.** You choose a folder, and it looks for these inside your projects:

| Folder | Only if |
|---|---|
| `node_modules` | There is a readable `package.json` and a lockfile, and it holds nothing but packages |
| `.next`, `.nuxt`, `.svelte-kit`, `.parcel-cache`, `.angular` | The project's `package.json` uses that framework |
| `target` | There is a `Cargo.toml`, a `Cargo.lock` and Cargo's own cache marker |
| `.pytest_cache`, `.mypy_cache`, `.ruff_cache` | It has a cache marker |

On top of that, no file in the project changed in the last 30 days, nothing running uses it, Git doesn't track it, and it is a real folder and not a link. If one of these is not certain, the folder stays, and "Left alone" tells you why.

Shooting junk takes two clicks and only **buries** it: the folder moves to `.kill-9mm-graveyard` in the folder you scanned. Undo puts it back. The space comes back when you empty the graveyard, and that has no undo.

**Caches.** npm and pip are cleaned with their own commands. Docker only gets `docker builder prune -f` and `docker image prune -f`, so containers, volumes and named images stay.

## What it never touches

- Databases, Docker, Ollama, editors, language servers, MCP servers, Claude and Codex
- System processes, and anything that belongs to another user
- Itself, and the terminal it runs in
- Any folder that isn't in the junk table above, so never `dist`, `build`, `vendor` or a Python environment
- System folders and your whole home folder: it refuses to scan them. Hidden folders are skipped
- Docker on another computer

It only looks at Node, Bun, Deno, Python, Ruby and PHP programs that listen on a port. If it can't tell what something is, it hides it.

## Flags

```bash
npx kill-9mm --list          # print the servers, kill nothing
npx kill-9mm --junk ~/code   # print old junk in that folder, delete nothing
npx kill-9mm --demo          # play with fake servers and fake junk
npx kill-9mm --no-open       # print the link, don't open the browser
```

## Is this safe?

- It runs on your computer only. The page listens on `127.0.0.1`, on a random port, with a new secret link every time.
- It makes no network calls. No analytics, no telemetry.
- It has no dependencies. The whole tool is one file, `kill-9mm.mjs`, so you can read it before you run it.
- Anything in use, or not clearly forgotten, needs a second click.
- Right before a kill it checks again that it is still the same process. Right before burying, it checks every rule again.
- It never follows links when it deletes. Other cleaners have wiped people's real files because `node_modules` [had a link inside](https://github.com/PowerShell/PowerShell/issues/26913). Before the first delete it makes a temp folder with a link to a test file, deletes the folder, and checks that the file is still there. If not, it refuses to delete anything.

## Limits

- "Nobody connected" means right now. An API that something calls once an hour can look forgotten.
- On Windows, a server started with a relative path, like `node server.js`, shows its script name instead of its folder. It can't be brought back from the page.
- "Bring it back" runs the same package script again. Variables you typed in front of the command are not kept, except the port.
- Dev servers in Go, Rust, Java and so on are not shown.
- After you empty the graveyard you need `npm install` again. If a package is gone from npm or from a private registry, that can't bring it back.
- New projects made with Vite and TypeScript keep a `.tmp` folder in `node_modules`. It isn't a package, so those projects are left alone for now.
- On Windows, other programs don't show which folder they work in. A project that is only open in an editor there is protected by the 30 day rule.
- On Windows, Docker's space shows up only after its disk file is compacted.
- Cleaning Docker has only been tested with simulated commands so far.

## Tested on

Every change is tested on real Windows, macOS and Linux machines, with Node 22 and 24. The tests start real servers, find them, shoot them and bring them back. They also bury, restore and delete real folders, and try to trick the tool into deleting files it shouldn't.

On macOS it was also played through in a browser with real Vite and Next.js apps, and with the real npm and pip clean commands.

## Other good tools

- [Mole](https://github.com/tw93/Mole) if you want to clean your whole Mac
- [kill-port](https://github.com/tiaanduplessis/kill-port) if you already know the port
- [fkill-cli](https://github.com/sindresorhus/fkill-cli) to search and kill any process
- [zombie-port-killer](https://zkill.dev) lists ports with project names in the terminal

## License

MIT
