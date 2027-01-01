// Test harness only. Upstream AutoScript is loaded byte-for-byte from a pinned revision.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { connect as tlsConnect } from 'node:tls';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

import { autoscript, revision } from './autoscript.mjs';
const root = path.resolve(import.meta.dirname, '../..');

function waitReady(child) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('probe readiness timed out')), 10000);
    child.once('exit', (code) => { clearTimeout(timer); reject(new Error(`probe exited: ${code}`)); });
    child.stdout.on('data', data => { if (data.toString().includes('READY')) { clearTimeout(timer); resolve(); } });
  });
}

test('unmodified AutoScript: URI → TLS WebSocket → headless peer → async polling → cancellation', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const dir = await mkdtemp(path.join(tmpdir(), 'firmica-interop-'));
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  // Ephemeral test key, never a document signing key. Trust is scoped to this browser process.
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  const pin = createHash('sha256').update(execFileSync('openssl',
    ['pkey','-pubin','-outform','DER'], {input:execFileSync('openssl',['x509','-in',cert,'-pubkey','-noout'])})).digest('base64');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>AutoScript interoperability test</title>
    <button id="sign">Request signature</button>
    <output id="result"></output><script src="/autoscript.js"></script><script>
    AutoScript.enableProgressDialog(false);
    AutoScript.setPortRange(49152, 49154);
    AutoScript.cargarAppAfirma();
    AutoScript.setKeyStore(AutoScript.KEYSTORE_PKCS11);
    document.querySelector('#sign').onclick = () => AutoScript.sign('c3ludGhldGljIHRlc3QgZG9jdW1lbnQ=', 'SHA256withRSA', 'CAdES', ${JSON.stringify('# Detached signature\nmode : explicit')},
      () => { window.operationResult = { unexpectedSuccess: true }; },
      (type, message, code) => { window.operationResult = { type, message, code }; document.querySelector('#result').textContent = type; });
    </script></html>`;
  const server = createServer((req,res) => {
    res.setHeader('Content-Type', req.url === '/autoscript.js' ? 'text/javascript' : 'text/html');
    res.end(req.url === '/autoscript.js' ? script : html);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser, probe, bootstrapUri;
  try {
    browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`] });
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    const frames = [];
    page.on('websocket', ws => {
      ws.on('framesent', frame => frames.push({ direction: 'sent', data: frame.payload, url: ws.url() }));
      ws.on('framereceived', frame => frames.push({ direction: 'received', data: frame.payload, url: ws.url() }));
    });
    const invoked = new Promise((resolve, reject) => {
      const launchProbe = async event => {
        if (!event.url.startsWith('afirma://')) return;
        cdp.off('Page.frameRequestedNavigation', launchProbe);
        try {
          bootstrapUri = event.url;
          const invocation = new URL(event.url);
          assert.equal(invocation.hostname, 'websocket');
          assert.equal(invocation.searchParams.get('v'), '4');
          assert.equal(invocation.searchParams.get('jvc'), '4');
          // Pass the captured URI directly to the headless transport probe.
          const binary = process.env.FIRMICA_PROBE || path.join(root, 'target/debug/examples/probe');
          probe = spawn(binary, [cert, key, origin, event.url], { stdio: ['ignore', 'pipe', 'inherit'] });
          probe.once('error', reject);
          await waitReady(probe);
          resolve();
        } catch (error) { reject(error); }
      };
      cdp.on('Page.frameRequestedNavigation', launchProbe);
    });
    await page.goto(origin);
    assert.equal(await page.evaluate(() => AutoScript.VERSION), '1.10.1');
    await Promise.all([page.locator('#sign').click(), invoked]);
    await page.waitForFunction(() => window.operationResult, undefined, { timeout: 20000 });
    const result = await page.evaluate(() => window.operationResult);
    assert.equal(result.type, 'es.gob.afirma.core.AOCancelledOperationException');
    assert.equal(result.code, 'AF500001');
    assert.ok(frames.some(f => f.direction === 'sent' && f.data.startsWith('echo=-idsession=')));
    assert.ok(frames.some(f => f.direction === 'received' && f.data === 'OK'));
    const sign = frames.find(f => f.direction === 'sent' && f.data.startsWith('afirma://sign?'));
    assert.ok(sign);
    const request = new URL(sign.data.split('@EOF', 1)[0]);
    assert.equal(Buffer.from(request.searchParams.get('ksb64'), 'base64url').toString(), 'PKCS11');
    assert.ok(frames.some(f => f.direction === 'received' && f.data === '#wait'));
    assert.ok(frames.some(f => f.direction === 'sent' && f.data.startsWith('getresult?')));
    assert.ok(frames.some(f => f.direction === 'received' && f.data === 'err-11:=AF500001 - Operation cancelled by user'));
    const endpoint = frames.find(f => f.direction === 'received' && f.data === 'OK').url;
    const session = new URL(bootstrapUri).searchParams.get('idsession');
    const exchange = message => page.evaluate(({endpoint,message}) => new Promise((resolve,reject) => {
      const ws = new WebSocket(endpoint);
      const timer = setTimeout(() => { ws.close(); reject(new Error('WebSocket response timed out')); },5000);
      ws.onopen = () => ws.send(message);
      ws.onmessage = event => { clearTimeout(timer); ws.close(); resolve(event.data); };
      ws.onerror = () => { clearTimeout(timer); reject(new Error('WebSocket failed')); };
    }),{endpoint,message});
    assert.equal(await exchange(`echo=-idsession=${session}@EOF`),'OK','reconnect retains session');
    assert.match(await exchange('getresult?idsession=invalidsession123'),/^err-00:=AF620010 - /);
    assert.match(await exchange(`getresult?idsession=${session}`),/^err-00:=AF600002 - /,'completed result cannot be replayed');
    assert.match(await exchange(`getresult?idsession=${session}&idsession=${session}`),/^err-00:=AF620010 - /,'duplicate session fields are rejected');
    const port = Number(new URL(endpoint).port);
    const ca = await readFile(cert);
    const handshake = (requestedOrigin,host) => new Promise((resolve,reject) => {
      const client = tlsConnect({host:'127.0.0.1',port,ca,rejectUnauthorized:true},() => {
        client.write(`GET / HTTP/1.1\r\nHost: ${host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: ${requestedOrigin}\r\n\r\n`);
      });
      let response = '';
      client.setTimeout(5000,() => client.destroy(new Error('handshake timed out')));
      client.on('error',reject);
      client.on('data',chunk => { response += chunk; if(response.includes('\r\n')) { client.destroy(); resolve(response.split('\r\n')[0]); } });
    });
    assert.match(await handshake('https://untrusted.invalid',`127.0.0.1:${port}`),/403/,'foreign origin is rejected by the transport listener');
    assert.match(await handshake(origin,`evil.invalid:${port}`),/403/,'unexpected Host is rejected');
    assert.match(await handshake(origin,`localhost:${port}`),/101/,'localhost Host is accepted for loopback TLS');
    const closeCode = await page.evaluate(endpoint => new Promise((resolve,reject) => {
      const ws = new WebSocket(endpoint);
      const timer = setTimeout(() => {ws.close(); reject(new Error('oversize response timed out'));},5000);
      ws.onopen = () => ws.send('x'.repeat(65537));
      ws.onclose = event => {clearTimeout(timer); resolve(event.code);};
      ws.onmessage = () => reject(new Error('oversized message was processed'));
    }),endpoint);
    assert.ok([1006,1009].includes(closeCode),'oversized message closes the connection');
    console.log(JSON.stringify({
      autoscript: '1.10.1', revision, advertisedProtocol: '4', protocol: '4.1', jvc: 4,
      callback: result.type, browser: browser.version(), frameCount: frames.length,
    }));
  } finally {
    probe?.kill('SIGTERM');
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive:true, force:true });
  }
});

test('unmodified AutoScript: selectCertificate → TLS WebSocket → headless peer → certificate DER', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const dir = await mkdtemp(path.join(tmpdir(), 'firmica-selectcert-'));
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  const leafDer = path.join(dir, 'leaf.der');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  execFileSync('openssl', ['x509','-in',cert,'-outform','DER','-out',leafDer], { stdio: 'ignore' });
  const expectedB64 = (await readFile(leafDer)).toString('base64');
  const pin = createHash('sha256').update(execFileSync('openssl',
    ['pkey','-pubin','-outform','DER'], {input:execFileSync('openssl',['x509','-in',cert,'-pubkey','-noout'])})).digest('base64');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>AutoScript selectCertificate test</title>
    <button id="select">Select certificate</button>
    <output id="result"></output><script src="/autoscript.js"></script><script>
    AutoScript.enableProgressDialog(false);
    AutoScript.setPortRange(49155, 49157);
    AutoScript.cargarAppAfirma();
    AutoScript.setKeyStore(AutoScript.KEYSTORE_PKCS11);
    document.querySelector('#select').onclick = () => AutoScript.selectCertificate('',
      (certificateB64) => { window.operationResult = { ok: true, certificateB64 }; document.querySelector('#result').textContent = 'ok'; },
      (type, message, code) => { window.operationResult = { ok: false, type, message, code }; document.querySelector('#result').textContent = type; });
    </script></html>`;
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', req.url === '/autoscript.js' ? 'text/javascript' : 'text/html');
    res.end(req.url === '/autoscript.js' ? script : html);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser, probe;
  try {
    browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`] });
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    const frames = [];
    page.on('websocket', ws => {
      ws.on('framesent', frame => frames.push({ direction: 'sent', data: frame.payload }));
      ws.on('framereceived', frame => frames.push({ direction: 'received', data: frame.payload }));
    });
    const invoked = new Promise((resolve, reject) => {
      const launchProbe = async event => {
        if (!event.url.startsWith('afirma://')) return;
        cdp.off('Page.frameRequestedNavigation', launchProbe);
        try {
          const binary = process.env.FIRMICA_PROBE || path.join(root, 'target/debug/examples/probe');
          probe = spawn(binary, [cert, key, origin, event.url], {
            stdio: ['ignore', 'pipe', 'inherit'],
            env: { ...process.env, FIRMICA_PROBE_CERT_DER: leafDer },
          });
          probe.once('error', reject);
          await waitReady(probe);
          resolve();
        } catch (error) { reject(error); }
      };
      cdp.on('Page.frameRequestedNavigation', launchProbe);
    });
    await page.goto(origin);
    await Promise.all([page.locator('#select').click(), invoked]);
    await page.waitForFunction(() => window.operationResult, undefined, { timeout: 20000 });
    const result = await page.evaluate(() => window.operationResult);
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(result.certificateB64, expectedB64);
    const selectFrame = frames.find(f => f.direction === 'sent' && f.data.startsWith('afirma://selectcert?'));
    assert.ok(selectFrame);
    const request = new URL(selectFrame.data.split('@EOF', 1)[0]);
    assert.equal(Buffer.from(request.searchParams.get('ksb64'), 'base64url').toString(), 'PKCS11');
    assert.ok(frames.some(f => f.direction === 'received' && f.data === '#wait'));
  } finally {
    probe?.kill('SIGTERM');
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test('unmodified AutoScript: saveDataToFile → TLS WebSocket → headless peer → OK', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const dir = await mkdtemp(path.join(tmpdir(), 'firmica-save-'));
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  const pin = createHash('sha256').update(execFileSync('openssl',
    ['pkey','-pubin','-outform','DER'], {input:execFileSync('openssl',['x509','-in',cert,'-pubkey','-noout'])})).digest('base64');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>AutoScript saveDataToFile test</title>
    <button id="save">Save file</button>
    <output id="result"></output><script src="/autoscript.js"></script><script>
    AutoScript.enableProgressDialog(false);
    AutoScript.setPortRange(49158, 49160);
    AutoScript.cargarAppAfirma();
    document.querySelector('#save').onclick = () => AutoScript.saveDataToFile(
      'c3ludGhldGljIHJlY2VpcHQ=', 'Save receipt', 'receipt.bin', 'bin', 'Synthetic receipt',
      (data) => { window.operationResult = { ok: true, data }; document.querySelector('#result').textContent = 'ok'; },
      (type, message, code) => { window.operationResult = { ok: false, type, message, code }; document.querySelector('#result').textContent = type; });
    </script></html>`;
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', req.url === '/autoscript.js' ? 'text/javascript' : 'text/html');
    res.end(req.url === '/autoscript.js' ? script : html);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser, probe;
  try {
    browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`] });
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    const frames = [];
    page.on('websocket', ws => {
      ws.on('framesent', frame => frames.push({ direction: 'sent', data: frame.payload }));
      ws.on('framereceived', frame => frames.push({ direction: 'received', data: frame.payload }));
    });
    const invoked = new Promise((resolve, reject) => {
      const launchProbe = async event => {
        if (!event.url.startsWith('afirma://')) return;
        cdp.off('Page.frameRequestedNavigation', launchProbe);
        try {
          const binary = process.env.FIRMICA_PROBE || path.join(root, 'target/debug/examples/probe');
          probe = spawn(binary, [cert, key, origin, event.url], {
            stdio: ['ignore', 'pipe', 'inherit'],
            env: { ...process.env, FIRMICA_PROBE_APPROVE_SAVE: '1' },
          });
          probe.once('error', reject);
          await waitReady(probe);
          resolve();
        } catch (error) { reject(error); }
      };
      cdp.on('Page.frameRequestedNavigation', launchProbe);
    });
    await page.goto(origin);
    await Promise.all([page.locator('#save').click(), invoked]);
    await page.waitForFunction(() => window.operationResult, undefined, { timeout: 20000 });
    const result = await page.evaluate(() => window.operationResult);
    assert.equal(result.ok, true, JSON.stringify(result));
    const saveFrame = frames.find(f => f.direction === 'sent' && f.data.startsWith('afirma://save?'));
    assert.ok(saveFrame);
    const request = new URL(saveFrame.data.split('@EOF', 1)[0]);
    assert.equal(request.searchParams.get('filename'), 'receipt.bin');
    assert.ok(frames.some(f => f.direction === 'received' && f.data === '#wait'));
    assert.ok(frames.some(f => f.direction === 'received' && f.data === 'OK'));
  } finally {
    probe?.kill('SIGTERM');
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test('unmodified AutoScript: signAndSaveToFile → TLS WebSocket → headless peer → signature and certificate', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const dir = await mkdtemp(path.join(tmpdir(), 'firmica-signandsave-'));
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  const leafDer = path.join(dir, 'leaf.der');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  execFileSync('openssl', ['x509','-in',cert,'-outform','DER','-out',leafDer], { stdio: 'ignore' });
  const expectedCertB64 = (await readFile(leafDer)).toString('base64');
  const pin = createHash('sha256').update(execFileSync('openssl',
    ['pkey','-pubin','-outform','DER'], {input:execFileSync('openssl',['x509','-in',cert,'-pubkey','-noout'])})).digest('base64');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>AutoScript signAndSaveToFile test</title>
    <button id="signandsave">Sign and save</button>
    <output id="result"></output><script src="/autoscript.js"></script><script>
    AutoScript.enableProgressDialog(false);
    AutoScript.setPortRange(49161, 49163);
    AutoScript.cargarAppAfirma();
    AutoScript.setKeyStore(AutoScript.KEYSTORE_PKCS11);
    document.querySelector('#signandsave').onclick = () => AutoScript.signAndSaveToFile(
      'sign', 'c3ludGhldGljIHRlc3QgZG9jdW1lbnQ=', 'SHA256withRSA', 'CAdES', ${JSON.stringify('mode=implicit')}, 'signed.csig',
      (signatureB64, certificateB64) => { window.operationResult = { ok: true, signatureB64, certificateB64 }; document.querySelector('#result').textContent = 'ok'; },
      (type, message, code) => { window.operationResult = { ok: false, type, message, code }; document.querySelector('#result').textContent = type; });
    </script></html>`;
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', req.url === '/autoscript.js' ? 'text/javascript' : 'text/html');
    res.end(req.url === '/autoscript.js' ? script : html);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser, probe;
  try {
    browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`] });
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    const frames = [];
    page.on('websocket', ws => {
      ws.on('framesent', frame => frames.push({ direction: 'sent', data: frame.payload }));
      ws.on('framereceived', frame => frames.push({ direction: 'received', data: frame.payload }));
    });
    const invoked = new Promise((resolve, reject) => {
      const launchProbe = async event => {
        if (!event.url.startsWith('afirma://')) return;
        cdp.off('Page.frameRequestedNavigation', launchProbe);
        try {
          const binary = process.env.FIRMICA_PROBE || path.join(root, 'target/debug/examples/probe');
          probe = spawn(binary, [cert, key, origin, event.url], {
            stdio: ['ignore', 'pipe', 'inherit'],
            env: { ...process.env, FIRMICA_PROBE_CERT_DER: leafDer },
          });
          probe.once('error', reject);
          await waitReady(probe);
          resolve();
        } catch (error) { reject(error); }
      };
      cdp.on('Page.frameRequestedNavigation', launchProbe);
    });
    await page.goto(origin);
    await Promise.all([page.locator('#signandsave').click(), invoked]);
    await page.waitForFunction(() => window.operationResult, undefined, { timeout: 20000 });
    const result = await page.evaluate(() => window.operationResult);
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(result.certificateB64, expectedCertB64);
    assert.equal(result.signatureB64, 'c3ludGhldGljIHRlc3QgZG9jdW1lbnQ=');
    const frame = frames.find(f => f.direction === 'sent' && f.data.startsWith('afirma://signandsave?'));
    assert.ok(frame);
    const request = new URL(frame.data.split('@EOF', 1)[0]);
    assert.equal(request.searchParams.get('cop'), 'sign');
    assert.equal(request.searchParams.get('filename'), 'signed.csig');
    assert.ok(frames.some(f => f.direction === 'received' && f.data === '#wait'));
  } finally {
    probe?.kill('SIGTERM');
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test('unmodified AutoScript: sequential selectCertificate → sign reuses one WebSocket session', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const dir = await mkdtemp(path.join(tmpdir(), 'firmica-multiop-'));
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  const leafDer = path.join(dir, 'leaf.der');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  execFileSync('openssl', ['x509','-in',cert,'-outform','DER','-out',leafDer], { stdio: 'ignore' });
  const expectedCertB64 = (await readFile(leafDer)).toString('base64');
  const pin = createHash('sha256').update(execFileSync('openssl',
    ['pkey','-pubin','-outform','DER'], {input:execFileSync('openssl',['x509','-in',cert,'-pubkey','-noout'])})).digest('base64');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>AutoScript sequential ops test</title>
    <button id="run">Select then sign</button>
    <output id="result"></output><script src="/autoscript.js"></script><script>
    AutoScript.enableProgressDialog(false);
    AutoScript.setPortRange(49164, 49166);
    AutoScript.cargarAppAfirma();
    AutoScript.setKeyStore(AutoScript.KEYSTORE_PKCS11);
    document.querySelector('#run').onclick = () => AutoScript.selectCertificate('',
      (certificateB64) => {
        AutoScript.sign('c3ludGhldGljIHRlc3QgZG9jdW1lbnQ=', 'SHA256withRSA', 'CAdES', ${JSON.stringify('mode=explicit')},
          () => { window.operationResult = { unexpectedSuccess: true }; },
          (type, message, code) => { window.operationResult = { ok: true, certificateB64, signCancelType: type, signCancelCode: code }; document.querySelector('#result').textContent = 'done'; });
      },
      (type, message, code) => { window.operationResult = { ok: false, stage: 'select', type, message, code }; });
    </script></html>`;
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', req.url === '/autoscript.js' ? 'text/javascript' : 'text/html');
    res.end(req.url === '/autoscript.js' ? script : html);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser, probe;
  let bootstrapCount = 0;
  try {
    browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`] });
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    const frames = [];
    page.on('websocket', ws => {
      ws.on('framesent', frame => frames.push({ direction: 'sent', data: frame.payload }));
      ws.on('framereceived', frame => frames.push({ direction: 'received', data: frame.payload }));
    });
    const invoked = new Promise((resolve, reject) => {
      cdp.on('Page.frameRequestedNavigation', async event => {
        if (!event.url.startsWith('afirma://')) return;
        bootstrapCount += 1;
        if (bootstrapCount > 1) return;
        try {
          const binary = process.env.FIRMICA_PROBE || path.join(root, 'target/debug/examples/probe');
          probe = spawn(binary, [cert, key, origin, event.url], {
            stdio: ['ignore', 'pipe', 'inherit'],
            env: { ...process.env, FIRMICA_PROBE_CERT_DER: leafDer },
          });
          probe.once('error', reject);
          await waitReady(probe);
          resolve();
        } catch (error) { reject(error); }
      });
    });
    await page.goto(origin);
    await Promise.all([page.locator('#run').click(), invoked]);
    await page.waitForFunction(() => window.operationResult, undefined, { timeout: 30000 });
    const result = await page.evaluate(() => window.operationResult);
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(result.certificateB64, expectedCertB64);
    assert.equal(result.signCancelType, 'es.gob.afirma.core.AOCancelledOperationException');
    assert.equal(result.signCancelCode, 'AF500001');
    assert.equal(bootstrapCount, 1, 'second operation should reuse the open WebSocket session');
    assert.ok(frames.some(f => f.direction === 'sent' && f.data.startsWith('afirma://selectcert?')));
    assert.ok(frames.some(f => f.direction === 'sent' && f.data.startsWith('afirma://sign?')));
  } finally {
    probe?.kill('SIGTERM');
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test('unmodified AutoScript: getMultiFileNameContentBase64, coSign, counterSign, and local JSON signBatchJSON', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const dir = await mkdtemp(path.join(tmpdir(), 'firmica-wave3d-'));
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  const leafDer = path.join(dir, 'leaf.der');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  execFileSync('openssl', ['x509','-in',cert,'-outform','DER','-out',leafDer], { stdio: 'ignore' });
  const expectedCertB64 = (await readFile(leafDer)).toString('base64');
  const pin = createHash('sha256').update(execFileSync('openssl',
    ['pkey','-pubin','-outform','DER'], {input:execFileSync('openssl',['x509','-in',cert,'-pubkey','-noout'])})).digest('base64');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>AutoScript Wave 3D test</title>
    <button id="run">Run Wave 3D ops</button>
    <script src="/autoscript.js"></script><script>
    AutoScript.enableProgressDialog(false);
    AutoScript.setPortRange(49167, 49169);
    AutoScript.cargarAppAfirma();
    document.querySelector('#run').onclick = () => {
      const results = {};
      const fail = (stage) => (type, message, code) => { window.operationResult = { ok: false, stage, type, message, code }; };
      AutoScript.getMultiFileNameContentBase64('Select files', 'pdf,xml', 'Docs', '/ignored/path',
        (filenames, datasB64) => {
          results.load = { filenames, datasB64 };
          AutoScript.coSign('c3ludGhldGlj', null, 'SHA256withRSA', 'CAdES', '',
            (sig, certB64) => {
              results.cosign = { sig, certB64 };
              AutoScript.counterSign('c3ludGhldGlj', 'SHA256withRSA', 'CAdES', 'target=leafs',
                (csig, ccert) => {
                  results.countersign = { sig: csig, certB64: ccert };
                  AutoScript.setLocalBatchProcess(true);
                  AutoScript.createBatch('SHA256withRSA', 'CAdES', 'sign', 'mode=implicit');
                  AutoScript.addDocumentToBatch('item-1', 'Zmlyc3Q=', 'CAdES', 'sign', '');
                  AutoScript.addDocumentToBatch('item-2', 'c2Vjb25k', 'AUTO', 'sign', '');
                  AutoScript.signBatchProcess(true, null, null, 'filters=nonexpired:',
                    (batchRes, batchCert) => {
                      results.batch = { batchRes, batchCert };
                      window.operationResult = { ok: true, results };
                    }, fail('batch'));
                }, fail('countersign'));
            }, fail('cosign'));
        }, fail('load'));
    };
    </script></html>`;
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', req.url === '/autoscript.js' ? 'text/javascript' : 'text/html');
    res.end(req.url === '/autoscript.js' ? script : html);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser, probe;
  try {
    browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`] });
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    const frames = [];
    const pageErrors = [];
    page.on('pageerror', err => pageErrors.push(String(err)));
    page.on('console', msg => { if (msg.type() === 'error') pageErrors.push(msg.text()); });
    page.on('websocket', ws => {
      ws.on('framesent', frame => frames.push({ direction: 'sent', data: frame.payload }));
      ws.on('framereceived', frame => frames.push({ direction: 'received', data: frame.payload }));
    });
    let bootstrapCount = 0;
    const invoked = new Promise((resolve, reject) => {
      cdp.on('Page.frameRequestedNavigation', async event => {
        if (!event.url.startsWith('afirma://')) return;
        bootstrapCount += 1;
        if (bootstrapCount > 1) return;
        try {
          const binary = process.env.FIRMICA_PROBE || path.join(root, 'target/debug/examples/probe');
          probe = spawn(binary, [cert, key, origin, event.url], {
            stdio: ['ignore', 'pipe', 'inherit'],
            env: { ...process.env, FIRMICA_PROBE_CERT_DER: leafDer, FIRMICA_PROBE_APPROVE_LOAD: '1' },
          });
          probe.once('error', reject);
          await waitReady(probe);
          resolve();
        } catch (error) { reject(error); }
      });
    });
    await page.goto(origin);
    await Promise.all([page.locator('#run').click(), invoked]);
    try {
      await page.waitForFunction(() => window.operationResult, undefined, { timeout: 45000 });
    } catch (err) {
      throw new Error(`${err.message}\npageErrors=${JSON.stringify(pageErrors)}\nframes=${JSON.stringify(frames)}`);
    }
    const out = await page.evaluate(() => window.operationResult);
    assert.equal(out.ok, true, JSON.stringify(out));
    assert.deepEqual(out.results.load.filenames, ['alpha.pdf', 'beta.xml']);
    assert.deepEqual(out.results.load.datasB64, [
      Buffer.from('first').toString('base64'),
      Buffer.from('second').toString('base64'),
    ]);
    assert.equal(out.results.cosign.certB64, expectedCertB64);
    assert.equal(out.results.cosign.sig, 'c3ludGhldGlj');
    assert.equal(out.results.countersign.certB64, expectedCertB64);
    assert.equal(out.results.countersign.sig, 'c3ludGhldGlj');
    assert.equal(out.results.batch.batchCert, expectedCertB64);
    assert.equal(out.results.batch.batchRes.signs.length, 2);
    assert.equal(out.results.batch.batchRes.signs[0].id, 'item-1');
    assert.equal(out.results.batch.batchRes.signs[0].result, 'DONE_AND_SAVED');
    assert.equal(out.results.batch.batchRes.signs[0].signature, 'Zmlyc3Q=');
    assert.equal(out.results.batch.batchRes.signs[1].id, 'item-2');
    assert.equal(out.results.batch.batchRes.signs[1].result, 'DONE_AND_SAVED');
    assert.equal(out.results.batch.batchRes.signs[1].signature, 'c2Vjb25k');
  } finally {
    probe?.kill('SIGTERM');
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test('unmodified AutoScript: sticky signatory, XAdES AUTO coSign, PAdES signatureRotation/fontColor, and FacturaE322 role', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const dir = await mkdtemp(path.join(tmpdir(), 'firmica-wave5-'));
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  const leafDer = path.join(dir, 'leaf.der');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  execFileSync('openssl', ['x509','-in',cert,'-outform','DER','-out',leafDer], { stdio: 'ignore' });
  const expectedCertB64 = (await readFile(leafDer)).toString('base64');
  const pin = createHash('sha256').update(execFileSync('openssl',
    ['pkey','-pubin','-outform','DER'], {input:execFileSync('openssl',['x509','-in',cert,'-pubkey','-noout'])})).digest('base64');
  const xmlB64 = Buffer.from('<doc><item>wave5</item></doc>').toString('base64');
  const pdfB64 = Buffer.from('%PDF-1.4\n').toString('base64');
  const padesProps = [
    'certificationLevel=0',
    'signatureRotation=90',
    'signaturePage=1',
    'signaturePositionOnPageLowerLeftX=10',
    'signaturePositionOnPageLowerLeftY=10',
    'signaturePositionOnPageUpperRightX=60',
    'signaturePositionOnPageUpperRightY=200',
    'layer2FontColor=blue',
    'layer2Text=Sello marginal',
  ].join('\n');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>AutoScript Wave 5 test</title>
    <button id="run">Run Wave 5 ops</button>
    <script src="/autoscript.js"></script><script>
    AutoScript.enableProgressDialog(false);
    AutoScript.setPortRange(49170, 49172);
    AutoScript.setStickySignatory(true);
    AutoScript.cargarAppAfirma();
    document.querySelector('#run').onclick = () => {
      const results = {};
      const fail = (stage) => (type, message, code) => { window.operationResult = { ok: false, stage, type, message, code }; };
      AutoScript.coSign(${JSON.stringify(xmlB64)}, null, 'SHA256withRSA', 'AUTO', '',
        (sig, certB64) => {
          results.xadesCosign = { sig, certB64 };
          // probe rejects decoded Sign requests with AF500001 (proving SignRequest::decode accepted all Wave 4/5 params).
          AutoScript.sign(${JSON.stringify(pdfB64)}, 'SHA256withRSA', 'PAdES', ${JSON.stringify(padesProps)},
            () => fail('pades-unexpected-ok')('unexpected', 'ok', '0'),
            (type, message, code) => {
              results.padesSign = { type, code };
              AutoScript.setStickySignatory(false);
              AutoScript.sign(${JSON.stringify(xmlB64)}, 'SHA256withRSA', 'FacturaE322', 'role=receptor\\nencoding=UTF-8',
                () => fail('facturae-unexpected-ok')('unexpected', 'ok', '0'),
                (feType, feMsg, feCode) => {
                  results.facturaeSign = { type: feType, code: feCode };
                  window.operationResult = { ok: true, results };
                });
            });
        }, fail('xades-cosign'));
    };
    </script></html>`;
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', req.url === '/autoscript.js' ? 'text/javascript' : 'text/html');
    res.end(req.url === '/autoscript.js' ? script : html);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser, probe;
  try {
    browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`] });
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    const frames = [];
    page.on('websocket', ws => {
      ws.on('framesent', frame => frames.push({ direction: 'sent', data: frame.payload }));
      ws.on('framereceived', frame => frames.push({ direction: 'received', data: frame.payload }));
    });
    let bootstrapCount = 0;
    const invoked = new Promise((resolve, reject) => {
      cdp.on('Page.frameRequestedNavigation', async event => {
        if (!event.url.startsWith('afirma://')) return;
        bootstrapCount += 1;
        if (bootstrapCount > 1) return;
        try {
          const binary = process.env.FIRMICA_PROBE || path.join(root, 'target/debug/examples/probe');
          probe = spawn(binary, [cert, key, origin, event.url], {
            stdio: ['ignore', 'pipe', 'inherit'],
            env: { ...process.env, FIRMICA_PROBE_CERT_DER: leafDer },
          });
          probe.once('error', reject);
          await waitReady(probe);
          resolve();
        } catch (error) { reject(error); }
      });
    });
    await page.goto(origin);
    await Promise.all([page.locator('#run').click(), invoked]);
    await page.waitForFunction(() => window.operationResult, undefined, { timeout: 45000 });
    const out = await page.evaluate(() => window.operationResult);
    assert.equal(out.ok, true, JSON.stringify(out));
    assert.equal(out.results.xadesCosign.certB64, expectedCertB64);
    assert.equal(out.results.xadesCosign.sig, xmlB64);
    assert.equal(out.results.padesSign.code, 'AF500001');
    assert.equal(out.results.facturaeSign.code, 'AF500001');
    const cosignFrame = frames.find(f => f.direction === 'sent' && f.data.startsWith('afirma://cosign?'));
    assert.ok(cosignFrame);
    assert.equal(new URL(cosignFrame.data.split('@EOF', 1)[0]).searchParams.get('sticky'), 'true');
  } finally {
    probe?.kill('SIGTERM');
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test('unmodified AutoScript: remote triphase signBatchJSON and signBatchXML', { timeout: 60000 }, async () => {
  const script = await autoscript();
  const dir = await mkdtemp(path.join(tmpdir(), 'firmica-triphase-'));
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  const leafDer = path.join(dir, 'leaf.der');
  execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  execFileSync('openssl', ['x509','-in',cert,'-outform','DER','-out',leafDer], { stdio: 'ignore' });
  const expectedCertB64 = (await readFile(leafDer)).toString('base64');
  const pin = createHash('sha256').update(execFileSync('openssl',
    ['pkey','-pubin','-outform','DER'], {input:execFileSync('openssl',['x509','-in',cert,'-pubkey','-noout'])})).digest('base64');
  const xmlBatch = '<?xml version="1.0" encoding="UTF-8"?><signbatch stoponerror="true" algorithm="SHA256"><singlesign id="xml-doc-1"><datasource>ref-1</datasource><format>XAdES</format><suboperation>sign</suboperation></singlesign></signbatch>';
  const xmlBatchB64 = Buffer.from(xmlBatch).toString('base64');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>AutoScript Remote Triphase Batch</title>
    <button id="run">Run triphase batches</button>
    <script src="/autoscript.js"></script><script>
    AutoScript.enableProgressDialog(false);
    AutoScript.setPortRange(49173, 49175);
    AutoScript.cargarAppAfirma();
    // Upstream AutoScript 1.10.1 (0d7f3cf) innerSignBatchXML references an undeclared
    // dataB64 variable instead of batchB64 (line 4465); defining var dataB64 = null
    // avoids ReferenceError while keeping AutoScript itself byte-for-byte unmodified.
    var dataB64 = null;
    document.querySelector('#run').onclick = () => {
      const results = {};
      const fail = (stage) => (type, message, code) => { window.operationResult = { ok: false, stage, type, message, code }; };
      AutoScript.setLocalBatchProcess(false);
      AutoScript.createBatch('SHA256withRSA', 'CAdES', 'sign', 'mode=implicit');
      AutoScript.addDocumentToBatch('remote-1', 'doc-ref-1', 'CAdES', 'sign', '');
      AutoScript.addDocumentToBatch('remote-2', 'doc-ref-2', 'PAdES', 'cosign', '');
      AutoScript.signBatchProcess(true, 'https://firma.example.gob.es/pre', 'https://firma.example.gob.es/post', 'filters=nonexpired:',
        (jsonRes, jsonCert) => {
          results.remoteJson = { jsonRes, jsonCert };
          AutoScript.signBatch(${JSON.stringify(xmlBatchB64)}, 'https://firma.example.gob.es/pre', 'https://firma.example.gob.es/post', 'filters=nonexpired:',
            (xmlRes, xmlCert) => {
              results.remoteXml = { xmlRes, xmlCert };
              window.operationResult = { ok: true, results };
            }, fail('remoteXml'));
        }, fail('remoteJson'));
    };
    </script></html>`;
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', req.url === '/autoscript.js' ? 'text/javascript' : 'text/html');
    res.end(req.url === '/autoscript.js' ? script : html);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let browser, probe;
  try {
    browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`] });
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Page.enable');
    let bootstrapCount = 0;
    const invoked = new Promise((resolve, reject) => {
      cdp.on('Page.frameRequestedNavigation', async event => {
        if (!event.url.startsWith('afirma://')) return;
        bootstrapCount += 1;
        if (bootstrapCount > 1) return;
        try {
          const binary = process.env.FIRMICA_PROBE || path.join(root, 'target/debug/examples/probe');
          probe = spawn(binary, [cert, key, origin, event.url], {
            stdio: ['ignore', 'pipe', 'inherit'],
            env: { ...process.env, FIRMICA_PROBE_CERT_DER: leafDer },
          });
          probe.once('error', reject);
          await waitReady(probe);
          resolve();
        } catch (error) { reject(error); }
      });
    });
    await page.goto(origin);
    await Promise.all([page.locator('#run').click(), invoked]);
    await page.waitForFunction(() => window.operationResult, undefined, { timeout: 45000 });
    const out = await page.evaluate(() => window.operationResult);
    assert.equal(out.ok, true, JSON.stringify(out));
    assert.equal(out.results.remoteJson.jsonCert, expectedCertB64);
    assert.equal(out.results.remoteJson.jsonRes.signs.length, 2);
    assert.equal(out.results.remoteJson.jsonRes.signs[0].id, 'remote-1');
    assert.equal(out.results.remoteJson.jsonRes.signs[0].result, 'DONE_AND_SAVED');
    assert.equal(out.results.remoteJson.jsonRes.signs[1].id, 'remote-2');
    assert.equal(out.results.remoteXml.xmlCert, expectedCertB64);
    const decodedXmlRes = Buffer.from(out.results.remoteXml.xmlRes, 'base64').toString('utf8');
    assert.ok(decodedXmlRes.includes('xml-doc-1'), decodedXmlRes);
    assert.ok(decodedXmlRes.includes('<result>OK</result>'), decodedXmlRes);
  } finally {
    probe?.kill('SIGTERM');
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});
