'use strict';
/*
 * End-to-end test: real allwebproxy binary + the real frontend crypto module.
 * Usage: node test/e2e.js [path-to-binary]
 */
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const AWP = require(path.join(__dirname, '..', 'web', 'crypto.js'));

const KEY = 'e2e-key-123';
const SECRET = 'e2e-secret-456-0123456789';
const UID = 'u_e2e';
const ADMIN = 'e2e-admin-789';
const BIN = process.argv[2] || path.join(__dirname, '..', 'tmp', 'awp.exe');

let passed = 0;
const failures = [];

function check(name, cond, extra) {
  if (cond) { passed++; console.log('  ok   ' + name); return; }
  failures.push(name + (extra ? ' :: ' + extra : ''));
  console.log('  FAIL ' + name + (extra ? ' :: ' + extra : ''));
}

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, 0x49, 0x48, 0x44, 0x52]);
const TS = Buffer.from([0x47, 0x40, 0x11, 0x10, 0x00, 0x01, 0x02, 0x03, 0x47, 0x40, 0x11, 0x10]);

function html(body) {
  return { type: 'text/html; charset=utf-8', body: '<!doctype html><html><head><title>t</title></head><body>' + body + '</body></html>' };
}

function makeUpstream(routes) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = req.url.split('?')[0];
      const route = routes[url];
      if (!route) { res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('nope'); return; }
      route(req, res);
    });
    server.listen(0, '127.0.0.1', () => resolve({ server: server, port: server.address().port }));
  });
}

// Minimal websocket endpoint: real handshake, then echo every byte back so the
// test can prove the tunnel is transparent in both directions.
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const wsSeen = [];

function wsAccept(key) {
  return crypto.createHash('sha1').update(String(key) + WS_GUID).digest('base64');
}

// wsClient performs a raw websocket handshake through the proxy.
function wsClient(port, target, headers) {
  return new Promise(function (resolve) {
    const key = crypto.randomBytes(16).toString('base64');
    const sock = net.connect(port, '127.0.0.1');
    let buf = Buffer.alloc(0);
    let done = false;
    let sent = false;
    const timer = setTimeout(function () { finish({ error: 'timeout', buf: buf.toString('latin1') }); }, 8000);

    function finish(res) {
      if (done) { return; }
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch (e) {}
      resolve(res);
    }

    sock.on('connect', function () {
      let req = 'GET ' + target + ' HTTP/1.1\r\nHost: 127.0.0.1:' + port + '\r\n'
        + 'Upgrade: websocket\r\nConnection: Upgrade\r\n'
        + 'Sec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n';
      Object.keys(headers || {}).forEach(function (k) { req += k + ': ' + headers[k] + '\r\n'; });
      sock.write(req + '\r\n');
    });
    sock.on('data', function (chunk) {
      buf = Buffer.concat([buf, chunk]);
      const headEnd = buf.indexOf('\r\n\r\n');
      if (!done && headEnd < 0) { return; }
      if (!done) {
        const head = buf.slice(0, headEnd).toString('latin1');
        const rest = buf.slice(headEnd + 4);
        const status = parseInt((head.split('\r\n')[0].split(' ')[1] || '0'), 10);
        if (status !== 101) { finish({ status: status, head: head }); return; }
        if (sent) { return; }
        sent = true;
        sock.write('PING-123');       // raw bytes, echoed back by the upstream
        setTimeout(function () {
          finish({ status: status, head: head, echo: buf.slice(buf.indexOf('\r\n\r\n') + 4).toString('latin1') });
        }, 400);
      }
    });
    sock.on('error', function (err) { finish({ error: String(err && err.message || err) }); });
  });
}

function textRoute(text, ctype) {
  return function (req, res) {
    res.writeHead(200, { 'Content-Type': ctype || 'text/plain; charset=utf-8' });
    res.end(text);
  };
}

function htmlRoute(body) {
  return function (req, res) {
    const r = html(body);
    res.writeHead(200, { 'Content-Type': r.type });
    res.end(r.body);
  };
}

async function freePort() {
  return new Promise((resolve) => {
    const s = http.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

async function waitHealth(base) {
  for (let i = 0; i < 100; i++) {
    try {
      const res = await fetch(base + '/api/health');
      if (res.ok) { return true; }
    } catch (e) {}
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

async function createSession(base, key, uid, url) {
  const res = await fetch(base + '/api/session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Api-Key': key },
    body: JSON.stringify({ uid: uid, url: url })
  });
  let body = null;
  try { body = await res.json(); } catch (e) {}
  return { status: res.status, body: body };
}

function envelopeHeaders(uid, key, extra) {
  const h = { 'X-Awp-Mode': 'envelope', 'X-Awp-Uid': uid, 'X-Api-Key': key };
  if (extra) { Object.keys(extra).forEach((k) => { h[k] = extra[k]; }); }
  return h;
}

async function envelopeRequest(proxyBase, uid, key, rel, init) {
  const opts = { method: (init && init.method) || 'GET', headers: envelopeHeaders(uid, key, init && init.headers) };
  if (init && init.body !== undefined) { opts.body = init.body; }
  const res = await fetch(proxyBase + rel, opts);
  if (res.status !== 200) { return { status: res.status, env: null }; }
  const env = await res.json();
  return { status: 200, env: env };
}

function open(env, key) {
  const k = AWP.deriveEnvelopeKey(key, env.hash);
  const nonce = AWP.b64uDecode(env.nonce);
  const ct = AWP.b64uDecode(env.ct);
  const aad = AWP.utf8(AWP.aadString(env.v, env.hash, env.kind, env.status, env.ts));
  return AWP.fromUtf8(AWP.gcmDecrypt(k, nonce, ct, aad));
}

async function main() {
  // Filled in once the second upstream knows its port.
  const refs = { hostB: '127.0.0.1:1' };
  const routesA = {
    '/': function (req, res) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><head><title>t</title></head><body><h1>home</h1>'
        + '<a id="rel" href="/next">next</a>'
        + '<a id="cross" href="http://' + refs.hostB + '/other">cross</a>'
        + '<img id="pic" src="/img.png">'
        + '<link rel="stylesheet" href="/s.css"></body></html>');
    },
    '/next': htmlRoute('<h1>second page</h1>'),
    '/img.png': function (req, res) { res.writeHead(200, { 'Content-Type': 'image/png' }); res.end(PNG); },
    '/s.css': textRoute('body{background:url(/bg.png)}', 'text/css'),
    '/bg.png': function (req, res) { res.writeHead(200, { 'Content-Type': 'image/png' }); res.end(PNG); },
    '/r': function (req, res) { res.writeHead(302, { Location: '/next' }); res.end(); },
    '/setcookie': function (req, res) { res.writeHead(200, { 'Content-Type': 'text/plain', 'Set-Cookie': 'sid=abc123; Path=/' }); res.end('cookie set'); },
    '/echo-cookie': function (req, res) { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('cookie=' + String(req.headers.cookie || '')); },
    '/headers': function (req, res) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(JSON.stringify(req.headers));
    },
    '/form': function (req, res) {
      let body = '';
      req.on('data', (c) => { body += c.toString('utf8'); });
      req.on('end', function () { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('posted:' + body); });
    },
    '/meta': function (req, res) { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<html><head><meta http-equiv="refresh" content="0;url=/next"></head><body>m</body></html>'); },
    '/headless': function (req, res) { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<p>no head here</p>'); },
    '/hls/master.m3u8': function (req, res) {
      res.writeHead(200, { 'Content-Type': 'application/vnd.apple.mpegurl' });
      res.end('#EXTM3U\r\n'
        + '#EXT-X-VERSION:6\r\n'
        + '#EXT-X-KEY:METHOD=AES-128,URI="key.bin"\r\n'
        + '#EXT-X-STREAM-INF:BANDWIDTH=800000\r\n'
        + '720p/index.m3u8\r\n'
        + '#EXT-X-STREAM-INF:BANDWIDTH=400000\r\n'
        + 'https://cdn2.example.com/low.m3u8\r\n'
        + '#EXT-X-ENDLIST\r\n');
    },
    '/hls/key.bin': function (req, res) { res.writeHead(200, { 'Content-Type': 'application/octet-stream' }); res.end(Buffer.from([1, 2, 3, 4])); },
    '/hls/720p/index.m3u8': function (req, res) {
      res.writeHead(200, { 'Content-Type': 'application/x-mpegURL' });
      res.end('#EXTM3U\r\n#EXT-X-TARGETDURATION:6\r\n#EXTINF:6.0,\r\nseg-1.ts\r\n#EXTINF:6.0,\r\n../seg-2.ts\r\n#EXT-X-ENDLIST\r\n');
    },
    '/hls/720p/seg-1.ts': function (req, res) { res.writeHead(200, { 'Content-Type': 'video/mp2t' }); res.end(TS); },
    '/hls/seg-2.ts': function (req, res) { res.writeHead(200, { 'Content-Type': 'video/mp2t' }); res.end(TS); }
  };
  const routesB = { '/other': htmlRoute('<h1>other host page</h1>') };

  const upA = await makeUpstream(routesA);
  const upB = await makeUpstream(routesB);

  upA.server.on('upgrade', function (req, socket) {
    wsSeen.push({ url: req.url, headers: req.headers });
    if (req.url.indexOf('/ws-deny') === 0) {
      socket.write('HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nno ws');
      socket.destroy();
      return;
    }
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
      + 'Sec-WebSocket-Accept: ' + wsAccept(req.headers['sec-websocket-key']) + '\r\n\r\n');
    socket.on('data', function (b) { socket.write(b); });
    socket.on('error', function () {});
  });
  const hostA = '127.0.0.1:' + upA.port;
  const hostB = '127.0.0.1:' + upB.port;
  refs.hostB = hostB;

  const port = await freePort();
  const base = 'http://127.0.0.1:' + port;
  // Piped stdio is blocked by the host sandbox, so the server logs go to a file.
  const serverLog = path.join(__dirname, '..', 'tmp', 'logs', 'e2e-server.log');
  const logFd = fs.openSync(serverLog, 'w');
  const child = spawn(BIN, ['--listen', '127.0.0.1:' + port, '--api-key', KEY, '--secret', SECRET,
    '--admin-key', ADMIN,
    '--allow-private', '--state-dir', path.join(__dirname, '..', 'tmp', 'e2e-state'), '--log-level', 'warn',
    '--persist-interval', '1s'],
    { stdio: ['ignore', logFd, logFd] });
  let childLog = '';
  try { childLog = fs.readFileSync(serverLog, 'utf8'); } catch (e) {}

  function cleanup(code) {
    try { child.kill(); } catch (e) {}
    upA.server.close();
    upB.server.close();
    setTimeout(function () { process.exit(code); }, 150);
  }

  try {
    const healthy = await waitHealth(base);
    if (!healthy) {
      try { childLog = fs.readFileSync(serverLog, 'utf8'); } catch (e) {}
      console.log('server did not start: ' + childLog);
      cleanup(1);
      return;
    }

    console.log('== api ==');
    const hres = await fetch(base + '/api/health');
    const hbody = await hres.json();
    check('health reports ok', hbody.ok === true, JSON.stringify(hbody).slice(0, 120));

    const noKey = await createSession(base, '', UID, 'http://' + hostA + '/');
    check('session without key is rejected', noKey.status === 401, 'status ' + noKey.status);

    const badKey = await createSession(base, 'wrong', UID, 'http://' + hostA + '/');
    check('session with wrong key is rejected', badKey.status === 401, 'status ' + badKey.status);

    const created = await createSession(base, KEY, UID, 'http://' + hostA + '/');
    check('session created', created.status === 200 && created.body && created.body.ok !== false, JSON.stringify(created.body).slice(0, 160));
    const hash = created.body.hash;
    const proxyBase = created.body.proxyBase;
    check('hash is 22 chars', typeof hash === 'string' && hash.length === 22, String(hash));
    check('proxyBase points at the hash', proxyBase === base + '/p/' + hash + '/', proxyBase);

    const second = await createSession(base, KEY, UID, 'http://' + hostA + '/');
    check('a new visit gets a new hash', second.body.hash !== hash, second.body.hash);

    console.log('== documents ==');
    const doc = await envelopeRequest(proxyBase, UID, KEY, hostA + '/');
    check('document envelope returned', doc.status === 200 && doc.env && doc.env.ok === true, JSON.stringify(doc.env && doc.env.error));
    const text = open(doc.env, KEY);
    check('decrypted html contains the page', text.indexOf('home') >= 0);
    check('bootstrap script injected', text.indexOf('/_awp/boot.js') >= 0);
    check('base href injected', text.indexOf('<base href="') >= 0);
    check('relative link rewritten', text.indexOf('/p/' + hash + '/' + hostA + '/next') >= 0, text.slice(0, 400));
    check('image src rewritten', text.indexOf('/p/' + hash + '/' + hostA + '/img.png') >= 0);
    check('stylesheet rewritten', text.indexOf('/p/' + hash + '/' + hostA + '/s.css') >= 0);
    check('cross host link rewritten', text.indexOf('/p/' + hash + '/' + hostB + '/other') >= 0, text.slice(0, 500));

    console.log('== direct documents ==');
    const directRes = await fetch(proxyBase + hostA + '/');
    const directText = await directRes.text();
    check('direct document is plain html', directRes.status === 200 && String(directRes.headers.get('content-type')).indexOf('text/html') === 0, 'status ' + directRes.status + ' ct ' + directRes.headers.get('content-type'));
    check('direct document is not encrypted', directText.indexOf('home') >= 0 && directText.indexOf('"ct"') < 0, directText.slice(0, 120));
    check('direct document flags the bootstrap', directText.indexOf('data-awp-direct="1"') >= 0, directText.slice(0, 300));
    check('direct document omits base href', directText.indexOf('<base href=') < 0, directText.slice(0, 300));
    check('direct document rewrites links', directText.indexOf('/p/' + hash + '/' + hostA + '/next') >= 0, directText.slice(0, 400));
    check('direct document sets referrer policy', directRes.headers.get('referrer-policy') === 'same-origin', String(directRes.headers.get('referrer-policy')));
    const bootRes = await fetch(base + '/_awp/boot.js');
    const bootSrc = await bootRes.text();
    check('bootstrap script is served', bootRes.status === 200 && bootSrc.indexOf('mapURL') >= 0, 'status ' + bootRes.status);

    console.log('== hls ==');
    const masterRes = await fetch(proxyBase + hostA + '/hls/master.m3u8');
    const masterText = await masterRes.text();
    check('playlist served as plain text', masterRes.status === 200 && String(masterRes.headers.get('content-type')).indexOf('mpegurl') >= 0, 'status ' + masterRes.status + ' ct ' + masterRes.headers.get('content-type'));
    check('playlist variant urls are rewritten', masterText.indexOf('/p/' + hash + '/' + hostA + '/hls/720p/index.m3u8') >= 0, masterText.slice(0, 300));
    check('playlist key uri is rewritten', masterText.indexOf('URI="' + base + '/p/' + hash + '/' + hostA + '/hls/key.bin"') >= 0, masterText.slice(0, 300));
    check('playlist external url is proxied', masterText.indexOf('/p/' + hash + '/cdn2.example.com/low.m3u8') >= 0, masterText.slice(0, 400));
    const mediaText = await (await fetch(proxyBase + hostA + '/hls/720p/index.m3u8')).text();
    check('media playlist segments are rewritten', mediaText.indexOf('/p/' + hash + '/' + hostA + '/hls/720p/seg-1.ts') >= 0, mediaText.slice(0, 300));
    check('media playlist relative parent is rewritten', mediaText.indexOf('/p/' + hash + '/' + hostA + '/hls/seg-2.ts') >= 0, mediaText.slice(0, 300));
    const tsRes = await fetch(proxyBase + hostA + '/hls/720p/seg-1.ts');
    const tsBuf = Buffer.from(await tsRes.arrayBuffer());
    check('ts segment passes through unchanged', tsRes.status === 200 && tsBuf.equals(TS), 'status ' + tsRes.status + ' bytes ' + tsBuf.length);
    const plEnvRes = await fetch(proxyBase + hostA + '/hls/master.m3u8', { headers: envelopeHeaders(UID, KEY) });
    const plEnvText = await plEnvRes.text();
    check('playlist stays plain even in envelope mode', plEnvRes.status === 200 && plEnvText.indexOf('#EXTM3U') === 0, plEnvText.slice(0, 80));

    console.log('== assets ==');
    const imgRes = await fetch(proxyBase + hostA + '/img.png');
    const imgBuf = Buffer.from(await imgRes.arrayBuffer());
    check('static image served directly', imgRes.status === 200 && imgBuf.equals(PNG), 'status ' + imgRes.status + ' bytes ' + imgBuf.length);
    const cssRes = await fetch(proxyBase + hostA + '/s.css');
    const cssText = await cssRes.text();
    check('css url rewritten', cssText.indexOf('/p/' + hash + '/' + hostA + '/bg.png') >= 0, cssText.slice(0, 200));

    console.log('== redirects ==');
    const redir = await envelopeRequest(proxyBase, UID, KEY, hostA + '/r');
    check('redirect reported as envelope', redir.env && redir.env.kind === 'redirect', JSON.stringify(redir.env).slice(0, 200));
    check('redirect target is a proxy url', redir.env && String(redir.env.redirect).indexOf(proxyBase) === 0, redir.env && redir.env.redirect);
    const nextRel = redir.env.redirect.slice(proxyBase.length);
    const page2 = await envelopeRequest(proxyBase, UID, KEY, nextRel);
    check('following the redirect yields page two', page2.env && open(page2.env, KEY).indexOf('second page') >= 0);

    console.log('== multi host ==');
    const other = await envelopeRequest(proxyBase, UID, KEY, hostB + '/other');
    check('cross host navigation works', other.env && other.env.ok === true && open(other.env, KEY).indexOf('other host page') >= 0, JSON.stringify(other.env && other.env.error));

    console.log('== forms and cookies ==');
    const posted = await envelopeRequest(proxyBase, UID, KEY, hostA + '/form', {
      method: 'POST', body: 'a=1&b=2', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });
    const postedText = posted.env ? open(posted.env, KEY) : '';
    check('form post reaches upstream', postedText.indexOf('posted:a=1&b=2') >= 0, postedText.slice(0, 120));

    await envelopeRequest(proxyBase, UID, KEY, hostA + '/setcookie');
    const echo = await envelopeRequest(proxyBase, UID, KEY, hostA + '/echo-cookie');
    check('server side cookie jar replays cookies', echo.env && open(echo.env, KEY).indexOf('sid=abc123') >= 0, echo.env ? open(echo.env, KEY) : '');

    const hdr = await envelopeRequest(proxyBase, UID, KEY, hostA + '/headers');
    const hdrText = hdr.env ? open(hdr.env, KEY).toLowerCase() : '';
    check('api key is not forwarded upstream', hdrText.length > 0 && hdrText.indexOf('x-api-key') < 0, hdrText.slice(0, 200));

    console.log('== websocket ==');
    const wsPath = '/p/' + hash + '/' + hostA + '/ws?room=1';
    const ws = await wsClient(port, wsPath);
    check('websocket upgrade tunnels through the proxy', ws.status === 101, JSON.stringify(ws).slice(0, 200));
    check('websocket bytes are relayed both ways', ws.echo === 'PING-123', JSON.stringify(ws.echo));
    const seen = wsSeen[wsSeen.length - 1] || { headers: {}, url: '' };
    check('websocket keeps the upstream path and query', seen.url === '/ws?room=1', seen.url);
    check('websocket origin is rewritten to the upstream', String(seen.headers.origin || '') === 'http://' + hostA, String(seen.headers.origin));
    check('websocket does not forward the api key', !seen.headers['x-api-key'], JSON.stringify(seen.headers).slice(0, 200));
    const wsDeny = await wsClient(port, '/p/' + hash + '/' + hostA + '/ws-deny');
    check('websocket refusal is passed through', wsDeny.status === 403, JSON.stringify(wsDeny).slice(0, 160));

    console.log('== rewrite extras ==');
    const metaDoc = await envelopeRequest(proxyBase, UID, KEY, hostA + '/meta');
    check('meta refresh converted to data attribute', metaDoc.env && open(metaDoc.env, KEY).indexOf('data-awp-refresh') >= 0);
    const headless = await envelopeRequest(proxyBase, UID, KEY, hostA + '/headless');
    const headlessText = headless.env ? open(headless.env, KEY) : '';
    check('bootstrap injected without a head tag', headlessText.indexOf('/_awp/boot.js') >= 0, headlessText.slice(0, 160));

    console.log('== auth on proxy paths ==');
    const wrongKeyFetch = await fetch(proxyBase + hostA + '/', { headers: envelopeHeaders(UID, 'nope') });
    check('proxy rejects a wrong key', wrongKeyFetch.status === 401, 'status ' + wrongKeyFetch.status);
    const wrongUid = await fetch(proxyBase + hostA + '/', { headers: envelopeHeaders('u_someone_else', KEY) });
    check('proxy rejects another uid', wrongUid.status === 403, 'status ' + wrongUid.status);

    console.log('== ssrf ==');
    // This server runs with --allow-private so it can reach the fake upstreams;
    // the SSRF guard itself is covered by the Go tests.
    const priv = await createSession(base, KEY, UID, 'http://10.0.0.1/');
    check('allow-private permits private targets', priv.status === 200, 'status ' + priv.status);
    const fileUrl = await createSession(base, KEY, UID, 'file:///etc/passwd');
    check('file scheme rejected', fileUrl.status === 400 || fileUrl.status === 403, 'status ' + fileUrl.status);

    console.log('== share links ==');
    const guestDefault = await (await fetch(base + '/api/admin/guest', { headers: { 'X-Admin-Key': ADMIN } })).json();
    check('guest freedom is on by default', guestDefault.enabled === true, JSON.stringify(guestDefault).slice(0, 120));

    const shareRes = await fetch(base + '/api/share', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 3600 })
    });
    const share = await shareRes.json();
    check('share link created', shareRes.status === 200 && !!share.link, JSON.stringify(share).slice(0, 160));
    check('share link points at /s/', String(share.link || '').indexOf('/s/') > 0, share.link);
    check('share payload hides the api key', JSON.stringify(share).indexOf(KEY) < 0);

    const pageRes = await fetch(share.link);
    const pageText = await pageRes.text();
    check('share page embeds the grant', pageRes.status === 200 && pageText.indexOf('window.__AWP_SHARE__') > 0, 'status ' + pageRes.status);

    const shareEnvRes = await fetch(share.entry, {
      headers: { 'X-Awp-Mode': 'envelope', 'X-Awp-Uid': UID, 'X-Awp-Share': share.share.secret }
    });
    const shareEnv = shareEnvRes.status === 200 ? await shareEnvRes.json() : null;
    check('share envelope decrypts with the link secret',
      !!shareEnv && open(shareEnv, share.share.secret).indexOf('home') >= 0, 'status ' + shareEnvRes.status);

    const noShareRes = await fetch(share.entry, { headers: { 'X-Awp-Mode': 'envelope', 'X-Awp-Uid': UID } });
    check('share envelope without the link secret is refused', noShareRes.status === 401, 'status ' + noShareRes.status);

    // Lock guests in before testing the strict scope.
    await fetch(base + '/api/admin/guest', {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({ enabled: false })
    });
    const outsideRes = await fetch(base + '/p/' + share.hash + '/' + hostB + '/other', { headers: { 'X-Awp-Uid': UID } });
    const outsideText = await outsideRes.text();
    check('share link refuses another host', outsideRes.status === 403 && outsideText.indexOf('only allows') > 0, 'status ' + outsideRes.status);

    const subRes = await fetch(base + '/p/' + share.hash + '/' + hostB + '/other', {
      headers: { 'X-Awp-Uid': UID, 'Sec-Fetch-Dest': 'script', Accept: '*/*' }
    });
    check('share link lets cdn subresources through', subRes.status === 200, 'status ' + subRes.status);

    // Guests may leave the link only while the admin policy allows it.
    await fetch(base + '/api/admin/guest', {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({ enabled: false })
    });
    const docRes = await fetch(base + '/p/' + share.hash + '/' + hostB + '/other', {
      headers: { 'X-Awp-Uid': UID, 'Sec-Fetch-Dest': 'document', Accept: 'text/html' }
    });
    check('share link refuses documents from another host when guests are locked in',
      docRes.status === 403, 'status ' + docRes.status);

    const revokeRes = await fetch(base + '/api/share/' + share.token, { method: 'DELETE', headers: { 'X-Api-Key': KEY } });
    check('share link revoked', revokeRes.status === 200, 'status ' + revokeRes.status);
    const afterRevoke = await fetch(share.link);
    check('revoked share link is gone', afterRevoke.status === 410, 'status ' + afterRevoke.status);

    console.log('== share management ==');
    const managed = await (await fetch(base + '/api/share', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 3600 })
    })).json();
    const mine = await (await fetch(base + '/api/shares?uid=' + encodeURIComponent(UID), { headers: { 'X-Api-Key': KEY } })).json();
    check('share list is filtered by uid', mine.count >= 1 && mine.shares.every(function (s) { return s.uid === UID; }), JSON.stringify(mine).slice(0, 140));
    check('share list returns a usable link', mine.shares.some(function (s) { return typeof s.link === 'string' && s.link.indexOf('/s/') > 0; }), 'no link');
    const noUid = await fetch(base + '/api/shares', { headers: { 'X-Api-Key': KEY } });
    check('share list needs a uid', noUid.status === 400, 'status ' + noUid.status);
    const otherUid = await (await fetch(base + '/api/shares?uid=nobody-else', { headers: { 'X-Api-Key': KEY } })).json();
    check('another uid sees nothing', otherUid.count === 0, JSON.stringify(otherUid).slice(0, 100));

    const adminNoKey = await fetch(base + '/api/admin/shares');
    check('admin api rejects a missing key', adminNoKey.status === 401, 'status ' + adminNoKey.status);
    const adminBadKey = await fetch(base + '/api/admin/shares', { headers: { 'X-Admin-Key': 'nope' } });
    check('admin api rejects a wrong key', adminBadKey.status === 401, 'status ' + adminBadKey.status);
    const adminAll = await (await fetch(base + '/api/admin/shares', { headers: { 'X-Admin-Key': ADMIN } })).json();
    check('admin sees every share', adminAll.count >= mine.count, 'count ' + adminAll.count);

    const victim = mine.shares[0];
    const delAdmin = await fetch(base + '/api/admin/shares/' + encodeURIComponent(victim.id), { method: 'DELETE', headers: { 'X-Admin-Key': ADMIN } });
    check('admin can delete a share', delAdmin.status === 200, 'status ' + delAdmin.status);
    check('deleted share stops working', (await fetch(victim.link)).status === 410, 'still alive');
    check('deleted share leaves the list', (await (await fetch(base + '/api/shares?uid=' + encodeURIComponent(UID), { headers: { 'X-Api-Key': KEY } })).json()).shares.every(function (s) { return s.id !== victim.id; }), 'still listed');

    console.log('== share reaper ==');
    const reaperCfg = await (await fetch(base + '/api/admin/reaper', { headers: { 'X-Admin-Key': ADMIN } })).json();
    check('reaper is on by default', reaperCfg.enabled === true && reaperCfg.idleDays === 7 && reaperCfg.minRemainingDays === 7, JSON.stringify(reaperCfg).slice(0, 120));
    const longShare = await (await fetch(base + '/api/share', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 30 * 86400 })
    })).json();
    const shortShare = await (await fetch(base + '/api/share', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 3600 })
    })).json();
    const cfgPut = await (await fetch(base + '/api/admin/reaper', {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({ enabled: true, idleDays: 0, minRemainingDays: 7 })
    })).json();
    check('reaper settings are writable', cfgPut.enabled === true && cfgPut.idleDays === 0, JSON.stringify(cfgPut).slice(0, 120));
    const reap1 = await (await fetch(base + '/api/admin/reap', { method: 'POST', headers: { 'X-Admin-Key': ADMIN } })).json();
    check('reaper removes the abandoned long link', reap1.reaped >= 1 && (await fetch(longShare.link)).status === 410, JSON.stringify(reap1).slice(0, 120));
    check('reaper keeps short lived links', (await fetch(shortShare.link)).status === 200, 'short link was reaped');
    await fetch(base + '/api/admin/reaper', {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({ enabled: false })
    });
    const reapOff = await (await fetch(base + '/api/admin/reap', { method: 'POST', headers: { 'X-Admin-Key': ADMIN } })).json();
    check('disabled reaper does nothing', reapOff.reaped === 0, JSON.stringify(reapOff).slice(0, 100));
    await fetch(base + '/api/admin/reaper', {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({ enabled: true, idleDays: 7, minRemainingDays: 7 })
    });
    console.log('== share ttl ==');
    const nowSec = Math.floor(Date.now() / 1000);
    const hoursShare = await (await fetch(base + '/api/share', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 7200 })
    })).json();
    check('custom hours are honoured', Math.abs(hoursShare.expiresAt - (nowSec + 7200)) < 90 && hoursShare.never === false,
      'exp ' + hoursShare.expiresAt);

    const daysShare = await (await fetch(base + '/api/share', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 3 * 86400 })
    })).json();
    check('custom days are honoured', Math.abs(daysShare.expiresAt - (nowSec + 3 * 86400)) < 90, 'exp ' + daysShare.expiresAt);

    const foreverRes = await fetch(base + '/api/share', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 0 })
    });
    const forever = await foreverRes.json();
    check('unlimited share has no deadline', foreverRes.status === 200 && forever.never === true && forever.expiresAt === 0,
      JSON.stringify(forever).slice(0, 140));
    const foreverPage = await fetch(forever.link);
    check('unlimited share page opens', foreverPage.status === 200, 'status ' + foreverPage.status);
    const foreverEntry = await fetch(forever.entry);
    check('unlimited share proxies the page', foreverEntry.status === 200 && (await foreverEntry.text()).indexOf('home') >= 0,
      'status ' + foreverEntry.status);
    await fetch(base + '/api/share/' + forever.token, { method: 'DELETE', headers: { 'X-Api-Key': KEY } });
    check('unlimited share can still be revoked', (await fetch(forever.link)).status === 410, 'revoke failed');
    console.log('== guests ==');
    const guestOff = await (await fetch(base + '/api/admin/guest', { headers: { 'X-Admin-Key': ADMIN } })).json();
    check('guest policy reflects the admin switch', guestOff.enabled === false, JSON.stringify(guestOff).slice(0, 80));

    await fetch(base + '/api/admin/guest', {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({ enabled: true })
    });
    // A fresh link: the one from the share section was revoked on purpose.
    const share2 = await (await fetch(base + '/api/share', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 3600 })
    })).json();
    const escapeRes = await fetch(base + '/p/' + share2.hash + '/' + hostB + '/other', {
      headers: { 'X-Awp-Uid': 'visitor-1', 'Sec-Fetch-Dest': 'document', Accept: 'text/html' }
    });
    const escapeText = escapeRes.status === 200 ? await escapeRes.text() : '';
    check('guests may leave the link when allowed', escapeRes.status === 200 && escapeText.indexOf('other host page') >= 0,
      'status ' + escapeRes.status);

    const writeRes = await fetch(base + '/p/' + share2.hash + '/' + hostB + '/other', {
      method: 'POST', headers: { 'X-Awp-Uid': 'visitor-1', 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'a=1'
    });
    check('guests still cannot write outside the scope', writeRes.status === 403, 'status ' + writeRes.status);

    const visitorUid = await fetch(base + '/p/' + share2.hash + '/' + hostA + '/', {
      headers: { 'X-Awp-Uid': 'visitor-2' }
    });
    check('a visitor uid does not break the shared session', visitorUid.status === 200, 'status ' + visitorUid.status);

    const shareCkNoAuth = await fetch(base + '/api/share/' + share2.token + '/cookies');
    check('share cookie api needs the link secret', shareCkNoAuth.status === 403, 'status ' + shareCkNoAuth.status);
    const shareCkPut = await fetch(base + '/api/share/' + share2.token + '/cookies', {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Awp-Share': share2.share.secret },
      body: JSON.stringify({ cookies: [{ name: 'guest', value: 'kept', domain: hostA.split(':')[0], path: '/' }] })
    });
    check('visitor can store cookies through the link', shareCkPut.status === 200, 'status ' + shareCkPut.status);
    const shareCkGet = await (await fetch(base + '/api/share/' + share2.token + '/cookies', {
      headers: { 'X-Awp-Share': share2.share.secret }
    })).json();
    check('visitor can read those cookies back', (shareCkGet.cookies || []).some(function (c) { return c.name === 'guest'; }),
      JSON.stringify(shareCkGet).slice(0, 140));
    const guestEcho = await fetch(base + '/p/' + share2.hash + '/' + hostA + '/echo-cookie', {
      headers: { 'X-Awp-Uid': 'visitor-2' }
    });
    const guestEchoText = await guestEcho.text();
    check('the stored cookie reaches upstream', guestEchoText.indexOf('guest=kept') >= 0, guestEchoText.slice(0, 120));
    console.log('== plugins ==');
    const pluginRes = await fetch(base + '/_awp/plugins.js');
    const pluginText = await pluginRes.text();
    check('plugin runtime is served', pluginRes.status === 200 && pluginText.indexOf('AWP_PLUGIN') > 0, 'status ' + pluginRes.status);
    const pdoc = await fetch(base + '/p/' + hash + '/' + hostA + '/');
    const ptext = await pdoc.text();
    check('plugin runtime is injected into documents',
      ptext.indexOf('/_awp/plugins.js') > 0 && ptext.indexOf('data-awp-host="' + hostA + '"') > 0, ptext.slice(0, 200));
    console.log('== cookies ==');
    const ck = await createSession(base, KEY, UID, 'http://' + hostA + '/');
    const ckHash = ck.body.hash;
    await fetch(base + '/p/' + ckHash + '/' + hostA + '/setcookie', { headers: { 'X-Api-Key': KEY } });
    const ckList = await (await fetch(base + '/api/session/' + ckHash + '/cookies', { headers: { 'X-Api-Key': KEY } })).json();
    check('cookie jar is readable by its owner', (ckList.cookies || []).some(function (c) { return c.name === 'sid'; }), JSON.stringify(ckList).slice(0, 160));
    const putRes = await fetch(base + '/api/session/' + ckHash + '/cookies', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ host: hostA, cookies: [{ name: 'vault', value: 'from-browser', domain: '127.0.0.1', path: '/' }] })
    });
    check('cookie jar accepts a browser-side push', putRes.status === 200, 'status ' + putRes.status);
    const echoVault = await (await fetch(base + '/p/' + ckHash + '/' + hostA + '/echo-cookie', { headers: { 'X-Api-Key': KEY } })).text();
    check('pushed cookie reaches upstream', echoVault.indexOf('vault=from-browser') >= 0, echoVault.slice(0, 120));
    const delRes = await fetch(base + '/api/session/' + ckHash + '/cookies?host=' + encodeURIComponent(hostA), { method: 'DELETE', headers: { 'X-Api-Key': KEY } });
    const delBody = await delRes.json();
    check('cookies can be cleared per host', delRes.status === 200 && delBody.removed > 0, JSON.stringify(delBody).slice(0, 120));

    console.log('== share cookies ==');
    const srcSess = await createSession(base, KEY, UID, 'http://' + hostA + '/');
    await fetch(base + '/p/' + srcSess.body.hash + '/' + hostA + '/setcookie', { headers: { 'X-Api-Key': KEY } });
    const carryShareRes = await fetch(base + '/api/share', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
      body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 600, source: srcSess.body.hash, carryCookies: true })
    });
    const carryShare = await carryShareRes.json();
    check('share link can carry the sharer cookies', carryShareRes.status === 200 && carryShare.cookies === true, JSON.stringify(carryShare).slice(0, 160));
    const shareCookieEcho = await fetch(carryShare.entry + 'echo-cookie', {
      headers: { 'X-Awp-Mode': 'envelope', 'X-Awp-Uid': UID, 'X-Awp-Share': carryShare.share.secret }
    });
    const shareCookieEnv = shareCookieEcho.status === 200 ? await shareCookieEcho.json() : null;
    check('share visitor inherits the sharer cookie', !!shareCookieEnv && open(shareCookieEnv, carryShare.share.secret).indexOf('sid=abc123') >= 0, 'status ' + shareCookieEcho.status);
    await fetch(base + '/api/share/' + carryShare.token, { method: 'DELETE', headers: { 'X-Api-Key': KEY } });
    const afterRevokeShare = await fetch(carryShare.link);
    check('revoked share drops its cookie snapshot', afterRevokeShare.status === 410, 'status ' + afterRevokeShare.status);
    console.log('== backend only ==');
    const bport = await freePort();
    const bbase = 'http://127.0.0.1:' + bport;
    const bfd = fs.openSync(path.join(__dirname, '..', 'tmp', 'logs', 'e2e-backend.log'), 'w');
    const bchild = spawn(BIN, ['--listen', '127.0.0.1:' + bport, '--api-key', KEY, '--secret', SECRET,
      '--allow-private', '--serve', 'backend', '--state-dir', path.join(__dirname, '..', 'tmp', 'e2e-backend-state'),
      '--log-level', 'warn'], { stdio: ['ignore', bfd, bfd] });
    try {
      const bok = await waitHealth(bbase);
      check('backend-only server starts', bok, 'no health');
      const rootRes = await fetch(bbase + '/');
      const rootText = await rootRes.text();
      check('backend-only root has no ui',
        rootRes.status === 200 && String(rootRes.headers.get('content-type')).indexOf('text/plain') === 0 && rootText.indexOf('<html') < 0,
        rootRes.status + ' ' + rootText.slice(0, 80));
      const bcreated = await createSession(bbase, KEY, UID, 'http://' + hostA + '/');
      check('backend-only creates sessions', bcreated.status === 200 && !!bcreated.body.hash, 'status ' + bcreated.status);
      const bdocRes = await fetch(bcreated.body.proxyBase + hostA + '/');
      const bdocText = await bdocRes.text();
      check('backend-only serves the proxied page', bdocRes.status === 200 && bdocText.indexOf('home') >= 0, 'status ' + bdocRes.status);
      const bshareRes = await fetch(bbase + '/api/share', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Api-Key': KEY },
        body: JSON.stringify({ uid: UID, url: 'http://' + hostA + '/', ttl: 600 })
      });
      const bshare = await bshareRes.json();
      const bsharePage = await fetch(bbase + '/s/' + bshare.token, { redirect: 'manual' });
      check('backend-only share link redirects to the page',
        bsharePage.status === 302 && String(bsharePage.headers.get('location')).indexOf('/p/') > 0,
        bsharePage.status + ' ' + bsharePage.headers.get('location'));
      const bapi = await fetch(bbase + '/api/info', { headers: { 'X-Api-Key': KEY } });
      const bapiBody = await bapi.json();
      check('info reports the serve mode', bapiBody.serve === 'backend' && bapiBody.documents === 'both', JSON.stringify(bapiBody).slice(0, 200));
    } finally {
      try { bchild.kill(); } catch (e) {}
      try { fs.closeSync(bfd); } catch (e) {}
    }

    console.log('== persistence ==');
    // Give the 1s flusher a moment, then restart the binary on the same port.
    await new Promise(function (r) { setTimeout(r, 1600); });
    try { child.kill(); } catch (e) {}
    await new Promise(function (r) { setTimeout(r, 900); });
    const logFd2 = fs.openSync(path.join(__dirname, '..', 'tmp', 'logs', 'e2e-server2.log'), 'w');
    const child2 = spawn(BIN, ['--listen', '127.0.0.1:' + port, '--api-key', KEY, '--secret', SECRET,
      '--allow-private', '--state-dir', path.join(__dirname, '..', 'tmp', 'e2e-state'), '--log-level', 'warn',
      '--persist-interval', '1s'], { stdio: ['ignore', logFd2, logFd2] });
    try {
      const healthy2 = await waitHealth(base);
      const restored = await fetch(base + '/api/session/' + hash, { headers: { 'X-Api-Key': KEY } });
      let restoredBody = null;
      try { restoredBody = await restored.json(); } catch (e) {}
      check('session survives a restart', healthy2 && restored.status === 200, 'status ' + restored.status + ' ' + JSON.stringify(restoredBody).slice(0, 120));
      const afterRestart = await envelopeRequest(proxyBase, UID, KEY, hostA + '/echo-cookie');
      check('cookies survive a restart', afterRestart.env && open(afterRestart.env, KEY).indexOf('sid=abc123') >= 0,
        afterRestart.env ? open(afterRestart.env, KEY) : 'no envelope');
    } finally {
      try { child2.kill(); } catch (e) {}
      try { fs.closeSync(logFd2); } catch (e) {}
    }
  } catch (err) {
    failures.push('exception: ' + (err && err.stack ? err.stack : err));
    console.log(err && err.stack ? err.stack : err);
  }

  console.log('');
  console.log('passed: ' + passed + ', failed: ' + failures.length);
  if (failures.length) {
    failures.forEach(function (f) { console.log('  - ' + f); });
    cleanup(1);
    return;
  }
  cleanup(0);
}

main();
