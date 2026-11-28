// Server render, then client: the server HTML must deny and say "loading", the browser must hydrate without a
// mismatch, load the .wasm and flip to "view allowed". Needs `next build` first and a Chromium (CHROMIUM=path).
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chromium } from 'playwright-core';

const port = 3100 + (process.pid % 500);
const server = spawn('npx', ['next', 'start', '-p', String(port)], { stdio: 'pipe' });
try {
  const url = `http://127.0.0.1:${port}/`;
  for (let i = 0; ; i++) {
    try {
      if ((await fetch(url)).ok) break;
    } catch {}
    assert.ok(i < 100, 'next start did not come up');
    await new Promise((resolve) => setTimeout(resolve, 100));
  }

  const html = await (await fetch(url)).text();
  assert.match(html, /engine: <!-- -->loading/);
  assert.match(html, /loading…/);
  assert.doesNotMatch(html, /view allowed/);
  assert.match(html, /hidden/);
  assert.doesNotMatch(html, />shown</);

  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
  try {
    const page = await browser.newPage();
    const problems = [];
    page.on('console', (message) => message.type() === 'error' && !message.location().url.endsWith('/favicon.ico') && problems.push(message.text()));
    page.on('pageerror', (error) => problems.push(String(error)));
    await page.goto(url);
    await page.waitForFunction(() => document.querySelector('#panel')?.textContent?.includes('view allowed'), null, { timeout: 15000 });
    assert.equal(await page.textContent('#gate'), 'shown');
    assert.deepEqual(problems, [], 'no hydration or console errors');
  } finally {
    await browser.close();
  }
  console.log('ok - nextjs example: server denies, client hydrates and allows after the wasm load');
} finally {
  server.kill();
}
