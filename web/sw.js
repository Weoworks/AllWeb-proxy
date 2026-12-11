/*
 * web/sw.js - AllWebProxy service worker.
 *
 * Direct mode serves a rewritten page from /p/{hash}/{host}/..., so a script
 * that builds a root-relative URL at runtime (for example
 * "/s/desktop/.../base.js") leaves the proxy path space: the request lands on
 * the shell origin instead of on the site. boot.js patches fetch, XHR and
 * WebSocket, but no JavaScript can intercept a <link> href, an <img> src a
 * framework assigns later, or a navigation to /watch.
 *
 * This worker sits in front of the whole origin and maps those stray requests
 * back into /p/{hash}/{host}/..., which is what lets heavy SPAs (YouTube) and
 * widget iframes (reCAPTCHA) render their real structure.
 *
 * Which session a request belongs to is learned from the requesting client:
 * boot.js posts {type:'awp-target', hash, host} and the pair is kept per client
 * id in the Cache API, so it survives the worker being stopped between
 * requests. Heavy sites rewrite their own document URL (YouTube ends up on the
 * bare origin), so referrer and client.url are not enough on their own.
 *
 * Everything here fails open: an unknown request goes to the network untouched,
 * and any error inside the worker falls back to the original request.
 */
'use strict';

// SW_VERSION is echoed back to a page that asks (see the awp-version message),
// which is the only reliable way to tell which build the browser is running.
var SW_VERSION = '2026-11-28-cross';

var ORIGIN = self.location.origin;
var TARGET_CACHE = 'awp-targets';
var TARGET_KEY = '/__awp/target/';

// Paths the proxy owns. Rewriting them would make the shell, the API or an
// already mapped document request loop back into itself.
var RESERVED = [
  '/', '/index.html', '/app.js', '/style.css', '/crypto.js', '/sw.js', '/tls.crt',
  '/api/', '/_awp/', '/p/'
];

// A share link is exactly /s/{token}: one segment, and a token always carries a
// dot. Sites use /s/ for their own assets too (YouTube player files live under
// /s/player/...), so anything deeper belongs to the proxied document.
function isShareLink(pathname) {
  if (pathname.indexOf('/s/') !== 0) { return false; }
  var rest = pathname.slice(3);
  if (!rest || rest.indexOf('/') >= 0) { return false; }
  return rest.indexOf('.') > 0;
}

function isReserved(pathname) {
  if (isShareLink(pathname)) { return true; }
  for (var i = 0; i < RESERVED.length; i++) {
    var r = RESERVED[i];
    if (r.length > 1 && r.charAt(r.length - 1) === '/') {
      if (pathname.indexOf(r) === 0) { return true; }
    } else if (pathname === r) {
      return true;
    }
  }
  return false;
}

// parseProxy splits /p/{hash}/{host}/rest into its two routing pieces. The host
// segment may carry a port, so only a slash terminates it.
function parseProxy(pathname) {
  if (pathname.indexOf('/p/') !== 0) { return null; }
  var rest = pathname.slice(3);
  var cut = rest.indexOf('/');
  if (cut <= 0) { return null; }
  var hash = rest.slice(0, cut);
  var tail = rest.slice(cut + 1);
  var cut2 = tail.indexOf('/');
  var host = cut2 < 0 ? tail : tail.slice(0, cut2);
  if (!hash || !host) { return null; }
  return { hash: hash, host: host };
}

function targetOf(rawURL) {
  if (!rawURL) { return null; }
  try { return parseProxy(new URL(rawURL).pathname); } catch (e) { return null; }
}

// lastTarget remembers the most recent session, so a request that hides both its
// referrer and its client (widget iframes, documents created by document.write)
// still maps into the right proxy space instead of hitting the shell.
var lastTarget = null;

// allOn mirrors the page's "third-party traffic goes through the proxy" setting.
// A target learned from a referrer carries no flag of its own, so this global is
// the fallback that keeps CDN and widget requests flowing through the proxy.
var allOn = true;

function remember(target) {
  if (target && target.hash && target.host) { lastTarget = target; }
  return target;
}

// perClient holds the session each browsing context belongs to. It is mirrored
// into the Cache API because a service worker is stopped when idle and heavy
// pages keep a document alive for minutes.
var perClient = Object.create(null);
var perClientWrites = 0;

function clientKey(id) { return TARGET_KEY + encodeURIComponent(id); }

function storeTarget(id, target) {
  if (!id || !target) { return Promise.resolve(); }
  perClient[id] = target;
  if (!self.caches) { return Promise.resolve(); }
  perClientWrites = perClientWrites + 1;
  return self.caches.open(TARGET_CACHE).then(function (c) {
    if (perClientWrites > 400) {
      perClientWrites = 0;
      return c.put(clientKey(id), new Response(JSON.stringify(target)));
    }
    return c.put(clientKey(id), new Response(JSON.stringify(target)));
  }).catch(function () {});
}

function readTarget(id) {
  if (!id) { return Promise.resolve(null); }
  if (perClient[id]) { return Promise.resolve(perClient[id]); }
  if (!self.caches) { return Promise.resolve(null); }
  return self.caches.open(TARGET_CACHE).then(function (c) {
    return c.match(clientKey(id));
  }).then(function (res) {
    if (!res) { return null; }
    return res.json();
  }).then(function (v) {
    if (!v || !v.hash || !v.host) { return null; }
    perClient[id] = v;
    return v;
  }).catch(function () { return null; });
}

// resolveTarget finds which session a stray request belongs to, strongest
// evidence first: the client that issued it, its referrer, its own URL.
function resolveTarget(event, req, skipClient) {
  var cid = event.clientId || event.resultingClientId || '';
  var known0 = skipClient ? Promise.resolve(null) : readTarget(cid);
  return known0.then(function (known) {
    if (known) { return remember(known); }
    var byRef = targetOf(req.referrer);
    if (byRef) { return remember(byRef); }
    // skipClient also disables the client-URL fallback: opening the shell in a
    // tab whose current URL is a /p/ page must not be sent back there.
    if (skipClient) { return null; }
    if (!cid || !self.clients || !self.clients.get) { return null; }
    return self.clients.get(cid).then(function (client) {
      var t = remember(client ? targetOf(client.url) : null);
      if (t) { return storeTarget(cid, t).then(function () { return t; }); }
      return null;
    });
  }).catch(function () { return null; });
}

// relay forwards a request to the mapped URL and returns the upstream answer
// as-is, so streaming bodies (video segments) stay streaming.
function relay(req, mapped) {
  var init = {
    method: req.method,
    headers: req.headers,
    mode: 'same-origin',
    credentials: 'same-origin',
    redirect: 'follow',
    cache: 'default'
  };
  if (req.method === 'GET' || req.method === 'HEAD') {
    return fetch(mapped, init);
  }
  return req.clone().arrayBuffer().then(function (body) {
    init.body = body;
    return fetch(mapped, init);
  });
}

// handleForeign maps a cross-site request into the session's proxy space. This
// is the only path for assets the page assembles at runtime and the backend
// never sees: widget iframes (reCAPTCHA), CDN modules, media hosts.
function handleForeign(event, req, url) {
  return resolveTarget(event, req).then(function (target) {
    if (!target) { return fetch(req); }
    var allow = target.all === undefined ? allOn : target.all !== false;
    if (!allow) { return fetch(req); }
    var mapped = ORIGIN + '/p/' + target.hash + '/' + url.host + url.pathname + url.search;
    if (req.mode === 'navigate' && req.method === 'GET') {
      return Response.redirect(mapped, 302);
    }
    return relay(req, mapped);
  }).catch(function () { return fetch(req); });
}

function handle(event, req, url, allowFallback, skipClient) {
  return resolveTarget(event, req, skipClient).then(function (target) {
    if (!target && allowFallback) { target = lastTarget; }
    if (!target) { return fetch(req); }
    var mapped = ORIGIN + '/p/' + target.hash + '/' + target.host + url.pathname + url.search;
    // A GET navigation is sent back into the proxy path space, so the document
    // keeps living under /p/ and every later relative URL resolves correctly.
    // POST navigations are relayed instead: a 302 would drop the body.
    if (req.mode === 'navigate' && req.method === 'GET') {
      return Response.redirect(mapped, 302);
    }
    return relay(req, mapped);
  }).catch(function () { return fetch(req); });
}

self.addEventListener('install', function () { self.skipWaiting(); });

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('message', function (event) {
  var data = event.data;
  if (data && data.type === 'awp-version') {
    if (event.source && event.source.postMessage) {
      event.source.postMessage({ type: 'awp-version', v: SW_VERSION });
    }
    return;
  }
  if (!data || data.type !== 'awp-target') { return; }
  var id = event.source && event.source.id;
  if (!id) { return; }
  var target = { hash: String(data.hash || ''), host: String(data.host || ''), all: data.all !== false };
  allOn = target.all;
  remember(target);
  event.waitUntil(storeTarget(id, target));
});

self.addEventListener('fetch', function (event) {
  var req = event.request;
  if (req.method === 'OPTIONS') { return; }
  var url;
  try { url = new URL(req.url); } catch (e) { return; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') { return; }
  // A request for another site (CDN, media host, widget) still has to reach the
  // user when their own network cannot reach it, so with proxyAll on it is
  // routed into the same session; the shell's own same-origin handling follows.
  if (url.origin !== ORIGIN) {
    event.respondWith(handleForeign(event, req, url));
    return;
  }
  // Any request that still carries a /p/ path teaches this worker which session
  // the surrounding documents belong to.
  var known = targetOf(url.href);
  if (known) { remember(known); }
  // A GET navigation to "/" is either the shell being opened or a proxied page
  // asking for its own root. Only the second has a session behind it, so it may
  // not use the lastTarget fallback.
  var navRoot = req.mode === 'navigate' && req.method === 'GET' &&
    (url.pathname === '/' || url.pathname === '/index.html');
  if (isReserved(url.pathname)) {
    if (!navRoot) { return; }
    // Opening the shell in a tab that already browsed a site must not be pulled
    // back into that site, so the client cache is skipped for this one request.
    event.respondWith(handle(event, req, url, false, true));
    return;
  }
  event.respondWith(handle(event, req, url, true));
});
