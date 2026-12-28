// Starts plain.mjs and quits, so plain.mjs loses its parent.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

if (process.env.KILL9MM_FIXTURE) {
  const plain = fileURLToPath(new URL('./plain.mjs', import.meta.url));
  const child = spawn(process.execPath, [plain], { detached: true, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
  child.stdout.once('data', (text) => {
    process.stdout.write(text, () => process.exit());
  });
}
