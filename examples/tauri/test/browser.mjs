// Builds nothing: run `npm run build` first. Serves dist/ with `vite preview` and loads it in headless Chromium
// (CHROMIUM=path): the .wasm must load and the synchronous checks must follow (deny before, allow ana, deny bob).
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chromium } from 'playwright-core';

const port = 4100 + (process.pid % 500);
const server = spawn('npx', ['vite', 'preview', '--port', String(port), '--strictPort', '--host', '127.0.0.1'], { stdio: 'pipe' });
try {
  const url = `http://127.0.0.1:${port}/`;
  for (let i = 0; ; i++) {
    try {
      if ((await fetch(url)).ok) break;
    } catch {}
    assert.ok(i < 100, 'vite preview did not come up');
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
  try {
    const page = await browser.newPage();
    const problems = [];
    page.on('pageerror', (error) => problems.push(String(error)));
    await page.goto(url);
    await page.waitForFunction(() => !document.getElementById('out')?.textContent?.startsWith('loading'), null, { timeout: 15000 });
    assert.equal(await page.textContent('#out'), 'before=false ana=true bob=false');
    assert.deepEqual(problems, []);
  } finally {
    await browser.close();
  }
  console.log('ok - tauri example: the wasm loads in a browser and the synchronous checks follow it');
} finally {
  server.kill();
}
