// Captures Cockpit (via port-forward) and renders the terminal transcript.
import { chromium } from 'playwright';
import fs from 'node:fs';

const out = process.argv[2] || 'demo-output';
const browser = await chromium.launch();
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
const page = await ctx.newPage();

try {
  await page.goto('https://localhost:9090/', { timeout: 60000 });
  await page.waitForSelector('#login-user-input', { timeout: 60000 });
  await page.screenshot({ path: `${out}/cockpit-login.png` });
  await page.fill('#login-user-input', 'enclave');
  await page.fill('#login-password-input', 'enclave-demo');
  await page.click('#login-button');
  await page.waitForTimeout(8000);
  // Turn on administrative access so system services and containers are visible.
  try {
    await page.getByRole('button', { name: /administrative access/i }).first().click({ timeout: 10000 });
    await page.locator('input[type=password]').first().fill('enclave-demo');
    await page.getByRole('button', { name: /authenticate/i }).click();
    await page.waitForTimeout(6000);
  } catch (e) { console.error('admin access:', e.message); }
  await page.screenshot({ path: `${out}/cockpit-overview.png` });
  for (const [name, path] of [['services', '/system/services#/?type=service&name=enclave'], ['podman', '/podman']]) {
    await page.goto(`https://localhost:9090${path}`);
    await page.waitForTimeout(6000);
    await page.screenshot({ path: `${out}/cockpit-${name}.png` });
  }
} catch (e) {
  console.error('cockpit screenshots failed:', e.message);
}

const t = fs.existsSync(`${out}/transcript.txt`) ? fs.readFileSync(`${out}/transcript.txt`, 'utf8') : '(no transcript)';
const esc = t.replace(/&/g, '&amp;').replace(/</g, '&lt;')
  .replace(/^(━━━ .* ━━━)$/gm, '<b class="h">$1</b>')
  .replace(/(HTTP 2\d\d)/g, '<b class="ok">$1</b>').replace(/(HTTP [45]\d\d|FAILED[^\n]*)/g, '<b class="bad">$1</b>');
const term = await ctx.newPage();
await term.setViewportSize({ width: 1200, height: 800 });
await term.setContent(`<html><body style="margin:0;background:#0d1117"><div style="font:14px/1.5 ui-monospace,Menlo,monospace;color:#c9d1d9;padding:24px 28px;white-space:pre-wrap">
<div style="color:#8b949e;margin-bottom:8px">root@enclave:~# ./vm-demo.sh</div>${esc}</div>
<style>.h{color:#58a6ff}.ok{color:#3fb950}.bad{color:#f85149}</style></body></html>`);
await term.screenshot({ path: `${out}/transcript.png`, fullPage: true });
await browser.close();
