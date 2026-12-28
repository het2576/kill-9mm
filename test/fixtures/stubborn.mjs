// Ignores the polite signal, so only SIGKILL works.
import { listen } from './listen.mjs';

process.on('SIGTERM', () => {});
listen();
