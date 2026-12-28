// Shared by the fixtures. "node --test" also opens every file in this folder, so without this
// variable nothing starts. Every server stops by itself after two minutes, whatever happens.
import http from 'node:http';

export function listen(port = 0) {
  if (!process.env.KILL9MM_FIXTURE) return;
  setTimeout(() => process.exit(), 120_000);
  const server = http.createServer((req, res) => res.end(String(process.pid)));
  server.listen(port, '127.0.0.1', () => console.log(`PID=${process.pid} PORT=${server.address().port}`));
}
