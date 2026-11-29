// The browser entry (`load`, `loadSync`, `loaded`) and its failure paths. The entry keeps one engine per process,
// so each scenario runs in a fresh process (`wasm-web-child.js <scenario>`) that exits 0 when it behaves.
import { execFileSync } from 'node:child_process';
import { harness } from './web-suite.js';

const { test } = harness('wasm-web');
const child = new URL('./wasm-web-child.js', import.meta.url).pathname;

const scenarios = [
  'sync-invalid-fails-closed',
  'sync-bytes',
  'sync-module',
  'load-missing-then-retry',
  'load-http-error',
  'load-wrong-mime',
  'load-bytes',
  'load-after-sync-returns-same',
  'load-in-flight-then-sync-refused',
  'load-failed-in-flight-then-sync-works',
  'refuses-native-backend',
  'node-entry',
];
for (const scenario of scenarios) {
  await test(scenario, () => {
    execFileSync(process.execPath, [child, scenario], { stdio: 'pipe' });
  });
}
