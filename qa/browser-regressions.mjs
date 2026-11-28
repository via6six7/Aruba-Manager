import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
const { chromium } = createRequire(import.meta.url)('playwright');
const root = path.resolve(process.argv[2] || '.');
let servingProduct = false;
const server = http.createServer((req, res) => {
  const productAsset = servingProduct && ['/app.js', '/styles.css'].includes(req.url);
  const relative = productAsset ? 'app-source/backend/app/static/' + req.url.slice(1) : (req.url.startsWith('/product/') || req.url.startsWith('/static/')) ? 'app-source/backend/app/static/' + req.url.slice(req.url.startsWith('/product/') ? 9 : 8) : 'source/assets/' + (req.url === '/' ? 'index.html' : req.url.slice(1));
  const file = path.resolve(root, relative);
  if (!file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); res.end(); return; }
  res.setHeader('Content-Type', file.endsWith('.js') ? 'application/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html');
  res.end(fs.readFileSync(file));
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${server.address().port}`;
const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH || '/usr/bin/chromium', headless: true, args: ['--no-sandbox']});
const failures = [];
const check = async (name, test) => { try { await test(); console.log('PASS', name); } catch (e) { failures.push(name); console.error('FAIL', name, e.message); } };
try {
  let page = await browser.newPage();
  page.setDefaultTimeout(5000);
  await page.route('**/api/**', async route => {
    if (route.request().url().endsWith('/api/events')) return route.fulfill({contentType: 'text/event-stream', body: ': keepalive\n\n'});
    await route.fulfill({json: {session: 'test', installer_version: 'test', ubuntu: {url: 'https://example.invalid/image'}}});
  });
  await page.goto(base + '/');
  await page.waitForFunction(() => document.querySelector('#versionLabel').textContent === 'vtest');
  await check('preserve exact administrator password', async () => {
    const password = await page.evaluate(() => {
      document.querySelector('#certFingerprint').textContent = 'a'.repeat(64);
      document.querySelector('#pvePassword').value = '  exact secret  ';
      return adminLoginRequest().password;
    });
    assert.equal(password, '  exact secret  ');
  });
  await check('changing endpoint clears trust and unlocks preparation', async () => {
    const result = await page.evaluate(() => {
      state.adminSession = 'old'; state.preparation = {preparation_id: 'old'};
      document.querySelector('#trustCert').checked = true;
      document.querySelector('#certBox').classList.remove('hidden');
      document.querySelector('#node').disabled = true;
      document.querySelector('#confirmPrepare').checked = true;
      document.querySelector('#confirmPrepare').disabled = true;
      document.querySelector('#confirmDeploy').checked = true;
      document.querySelector('#pveHost').value = 'new.example.net';
      document.querySelector('#pveHost').dispatchEvent(new Event('input'));
      return {
        trusted: document.querySelector('#trustCert').checked,
        pin: document.querySelector('#certFingerprint').textContent,
        locked: document.querySelector('#node').disabled,
        approved: document.querySelector('#confirmPrepare').checked,
        deployApproved: document.querySelector('#confirmDeploy').checked,
      };
    });
    assert.deepEqual(result, {trusted: false, pin: '', locked: false, approved: false, deployApproved: false});
  });
  await check('reconnect restores deployment credentials and progress', async () => {
    await page.evaluate(() => appendLog({type: 'snapshot', data: {
      running: true,
      result: {status: 'installing', application_username: 'admin', one_time_application_password: 'Synthetic-App!', linux_admin_user: 'arubaadmin', one_time_linux_password: 'Synthetic-Linux!', ssh_private_key_path: 'C:\\test-key'},
      event: {type: 'progress', phase: 'upload', percent: 42, message: 'Uploading'},
    }}));
    assert.equal(await page.locator('[data-panel="6"]').evaluate(el => el.classList.contains('show')), true);
    assert.equal(await page.locator('#deploymentAppPassword').textContent(), 'Synthetic-App!');
    assert.equal(await page.locator('#percentLabel').textContent(), '42%');
  });
  await page.close();
  page = await browser.newPage();
  page.setDefaultTimeout(5000);
  page.on('pageerror', error => console.error('PAGE ERROR', error.message));
  await page.route('**/api/v1/auth/me', route => route.fulfill({status:401,json:{detail:'Not signed in'}}));
  servingProduct = true;
  await page.goto(base + '/product/index.html');
  await page.route('**/api/v1/auth/login', route => route.fulfill({status: 401, json: {detail: 'invalid username or password'}}));
  await page.locator('#login-username').fill('admin');
  await page.locator('#login-password').fill('wrong password');
  await page.locator('#login-form').evaluate(form => form.requestSubmit());
  await check('failed login shows authentication error', async () => {
    await page.waitForFunction(() => document.querySelector('#login-error').textContent.length > 0);
    assert.equal(await page.locator('#login-error').textContent(), 'invalid username or password');
  });
  await check('session expiry closes dialogs and clears cached secrets', async () => {
    const result = await page.evaluate(() => {
      state.user = {role:'administrator'};
      document.querySelector('#credential-dialog').showModal();
      document.querySelector('#login-password').value = 'old secret';
      showLogin();
      return {open: document.querySelector('#credential-dialog').open, password: document.querySelector('#login-password').value};
    });
    assert.deepEqual(result, {open: false, password: ''});
  });
} finally {
  await browser.close();
  server.close();
}
if (failures.length) throw new Error(`${failures.length} browser regressions failed: ${failures.join(', ')}`);
