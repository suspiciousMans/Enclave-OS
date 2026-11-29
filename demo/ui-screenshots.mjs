// Screenshots for demo/ui-demo.sh.
import { chromium } from 'playwright';
const out = process.argv[2] || 'ui-output';
const browser = await chromium.launch();
const shot = async (page, name) => { await page.screenshot({ path: `${out}/${name}.png`, fullPage: true }); console.log('wrote', name); };

for (const [label, opts] of [['desktop', { viewport: { width: 1360, height: 900 }, deviceScaleFactor: 2 }], ['phone', { viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, isMobile: true }]]) {
  for (const scheme of label === 'desktop' ? ['light', 'dark'] : ['light']) {
    const ctx = await browser.newContext({ ...opts, colorScheme: scheme });
    const p = await ctx.newPage();
    const sfx = `${label}${scheme === 'dark' ? '-dark' : ''}`;
    await p.goto('http://127.0.0.1:18443/?token=demo-token');
    await shot(p, `fleet-overview-${sfx}`);
    if (scheme === 'light') {
      await p.goto('http://127.0.0.1:18443/devices/dev-3f2a91c04b7e');
      await shot(p, `fleet-device-${sfx}`);
    }
    if (label === 'desktop' && scheme === 'light') {
      await p.goto('http://127.0.0.1:18443/devices/dev-a81c22d9e013');
      await shot(p, 'fleet-device-degraded-desktop');
      await p.goto('http://127.0.0.1:18443/devices/dev-c4419ab03d55');
      await shot(p, 'fleet-device-locked-desktop');
    }
    await ctx.close();
  }
}

// Setup wizard, walked through as the person would.
const ctx = await browser.newContext({ viewport: { width: 1100, height: 900 }, deviceScaleFactor: 2 });
const p = await ctx.newPage();
const base = 'http://127.0.0.1:18090';
await p.goto(base + '/step/welcome'); await shot(p, 'setup-1-welcome');
await p.click('button.primary');
await p.fill('[name=hostname]', 'front-desk'); await p.selectOption('[name=timezone]', { label: 'America/Chicago' }).catch(() => {});
await shot(p, 'setup-2-name'); await p.click('button.primary');
await p.fill('[name=fullname]', 'Dana Reyes'); await p.fill('[name=username]', 'dreyes');
await p.fill('[name=password]', 'Correct-Horse-9'); await p.fill('[name=password2]', 'Correct-Horse-9');
await shot(p, 'setup-3-admin'); await p.click('button.primary');
await p.check('[name=signin][value=ad]'); await p.fill('[name=ad_user]', 'it-admin'); await p.fill('[name=ad_pass]', 'Join-Pass-1'); await p.fill('[name=ad_group]', 'Clinic Staff');
await shot(p, 'setup-4-signin'); await p.click('button.primary');
await p.fill('[name=enroll]', 'ab'.repeat(24)); await shot(p, 'setup-5-connect'); await p.click('button.primary');
await shot(p, 'setup-6-backup');
await p.check('[name=confirmed]'); await p.click('button.primary');
await shot(p, 'setup-7-model'); await p.click('button.primary');
await shot(p, 'setup-8-review');
await p.click('button.primary');
await p.waitForURL('**/done'); await shot(p, 'setup-9-done');
const phone = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, isMobile: true });
const pp = await phone.newPage(); await pp.goto(base + '/pin'); await shot(pp, 'setup-pin-phone');
await browser.close();
