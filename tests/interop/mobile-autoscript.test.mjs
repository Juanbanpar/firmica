import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { test } from 'node:test';
import { chromium, devices } from 'playwright';
import { autoscript } from './autoscript.mjs';

const origin = 'https://firmica-mobile.example';
const root = path.resolve(import.meta.dirname, '../..');
const peer = process.env.FIRMICA_MOBILE_PROBE || path.join(root, 'target/debug/examples/mobile_probe');
const html = `<!doctype html><meta charset="utf-8"><title>Mobile AutoScript interoperability</title>
  <button id="sign">Sign</button><script src="/autoscript.js"></script><script>
    AutoScript.enableProgressDialog(false);
    AutoScript.setServlets(location.origin + '/storage', location.origin + '/retrieve');
    AutoScript.cargarAppAfirma();
    document.querySelector('#sign').onclick = () => {
      window.outcome = undefined;
      AutoScript.sign(window.documentBase64, 'SHA256withRSA', 'CAdES', null,
        (signature, certificate) => { window.outcome = { signature, certificate }; },
        (type, message, code) => { window.outcome = { type, code }; });
    };
  </script>`;

test('pinned mobile AutoScript uses AES for results and for indirect requests after AES negotiation', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage(devices['iPhone 13']);
    const files = new Map();
    await page.route('**/*', async route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin) return route.abort();
      if (url.pathname === '/') return route.fulfill({ contentType: 'text/html', body: html });
      if (url.pathname === '/autoscript.js') {
        return route.fulfill({ contentType: 'text/javascript', body: script });
      }
      const params = new URLSearchParams(route.request().postData() || url.search);
      if (params.get('op') === 'check') return route.fulfill({ body: 'OK\n' });
      assert.equal(route.request().method(), 'POST');
      assert.equal(params.get('v'), '1_0');
      const id = params.get('id');
      assert.match(id, /^[A-Za-z0-9]{20}$/);
      if (url.pathname === '/storage') {
        assert.equal(params.get('op'), 'put');
        files.set(id, params.get('dat'));
        return route.fulfill({ body: 'OK\n' });
      }
      assert.equal(url.pathname, '/retrieve');
      assert.equal(params.get('op'), 'get');
      const result = files.get(id);
      if (result) files.delete(id);
      return route.fulfill({ body: result ? result + '\n' : 'err-06:= Data not found\n' });
    });

    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    await page.goto(origin);
    assert.ok(await page.evaluate(() => window.isSecureContext && !!crypto.subtle));
    assert.equal(await page.evaluate(() => AutoScript.VERSION), '1.10.1');
    const certificate = Buffer.from('synthetic certificate').toString('base64');
    const sign = async (document, indirect, expectDes = false) => {
      await page.evaluate(data => { window.documentBase64 = data; }, document.toString('base64'));
      const captured = new Promise(resolve => {
        const listener = ({ url }) => {
          if (!url.startsWith('afirma://sign?')) return;
          cdp.off('Page.frameRequestedNavigation', listener);
          resolve(url);
        };
        cdp.on('Page.frameRequestedNavigation', listener);
      });
      await page.locator('#sign').click();
      const uri = await captured;
      const params = new URL(uri).searchParams;
      assert.ok(params.has('cipher'));
      assert.equal(params.has('fileid'), indirect);
      let requestBody = '';
      if (indirect) {
        assert.equal(params.get('rtservlet'), origin + '/retrieve');
        const file = params.get('fileid');
        requestBody = files.get(file);
        if (expectDes) {
          assert.match(requestBody, /^[0-7]\.[A-Za-z0-9_-]+=*$/);
        } else {
          assert.match(requestBody, /^[A-Za-z0-9_-]+=*$/);
        }
        files.delete(file);
      }
      const id = params.get(indirect ? 'rid' : 'id');
      assert.equal(params.get('stservlet'), origin + '/storage');
      const result = execFileSync(peer, { input: uri + '\n' + requestBody + '\n', encoding: 'utf8' });
      files.set(id, result.trimEnd());
      await page.waitForFunction(() => window.outcome);
      const outcome = await page.evaluate(() => window.outcome);
      if (document.toString() === 'cancel') {
        assert.equal(outcome.type, 'es.gob.afirma.core.AOCancelledOperationException');
      } else {
        assert.deepEqual(outcome, { signature: document.toString('base64'), certificate });
      }
    };

    // First operation is a >4 KiB indirect request (encrypted by AutoScript 1.10.1 with
    // legacy DES-ECB before the first AES-256-CBC response flips newCiphersSupported = true).
    await sign(Buffer.alloc(4096, 0xaa), true, true);
    // Subsequent indirect request must now be encrypted with AES-256-CBC (no `<pad>.` prefix).
    await sign(Buffer.alloc(4096, 0xfe), true, false);
    await sign(Buffer.from('inline synthetic document'), false);
    await sign(Buffer.from('cancel'), false);
    assert.equal(files.size, 0);
  } finally {
    await browser.close();
  }
});

test('pinned desktop forceWSMode AutoScript uses AES-256 intermediate server with aw=true', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const browser = await chromium.launch();
  const desktopHtml = `<!doctype html><meta charset="utf-8"><title>Desktop forceWSMode test</title>
    <button id="sign">Sign</button><script src="/autoscript.js"></script><script>
      AutoScript.enableProgressDialog(false);
      AutoScript.setForceWSMode(true);
      AutoScript.setServlets(location.origin + '/storage', location.origin + '/retrieve');
      AutoScript.cargarAppAfirma();
      document.querySelector('#sign').onclick = () => {
        window.outcome = undefined;
        AutoScript.sign(window.documentBase64, 'SHA256withRSA', 'CAdES', null,
          (signature, certificate) => { window.outcome = { signature, certificate }; },
          (type, message, code) => { window.outcome = { type, code }; });
      };
    </script>`;
  try {
    const page = await browser.newPage();
    const files = new Map();
    await page.route('**/*', async route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin) return route.abort();
      if (url.pathname === '/') return route.fulfill({ contentType: 'text/html', body: desktopHtml });
      if (url.pathname === '/autoscript.js') {
        return route.fulfill({ contentType: 'text/javascript', body: script });
      }
      const params = new URLSearchParams(route.request().postData() || url.search);
      if (params.get('op') === 'check') return route.fulfill({ body: 'OK\n' });
      const id = params.get('id');
      if (url.pathname === '/storage') {
        files.set(id, params.get('dat'));
        return route.fulfill({ body: 'OK\n' });
      }
      const result = files.get(id);
      if (result) files.delete(id);
      return route.fulfill({ body: result ? result + '\n' : 'err-06:= Data not found\n' });
    });

    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    await page.goto(origin);
    const certificate = Buffer.from('synthetic certificate').toString('base64');
    const doc = Buffer.from('desktop forceWSMode inline payload');
    await page.evaluate(data => { window.documentBase64 = data; }, doc.toString('base64'));
    const captured = new Promise(resolve => {
      const listener = ({ url }) => {
        if (!url.startsWith('afirma://sign?')) return;
        cdp.off('Page.frameRequestedNavigation', listener);
        resolve(url);
      };
      cdp.on('Page.frameRequestedNavigation', listener);
    });
    await page.locator('#sign').click();
    const uri = await captured;
    const params = new URL(uri).searchParams;
    assert.equal(params.get('aw'), 'true');
    assert.ok(params.has('cipher'));
    const result = execFileSync(peer, { input: uri + '\n\n', encoding: 'utf8' });
    files.set(params.get('id'), result.trimEnd());
    await page.waitForFunction(() => window.outcome);
    assert.deepEqual(await page.evaluate(() => window.outcome), {
      signature: doc.toString('base64'),
      certificate,
    });
  } finally {
    await browser.close();
  }
});
