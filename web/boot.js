/*
 * web/boot.js - injected into every proxied document.
 *
 * Two modes:
 *   - envelope (default): the parent app holds the key, decrypts the document
 *     and writes it into a sandboxed iframe. Clicks, form submissions and meta
 *     refreshes are translated into postMessage intents.
 *   - direct (data-awp-direct="1"): the browser loaded the proxy URL itself, so
 *     native navigation, cookies, storage and history already behave normally.
 *     This script then only maps URLs that page scripts build at runtime
 *     (fetch, XHR, EventSource, sendBeacon, WebSocket, history) into the proxy
 *     path space, and reports the current URL back to the parent.
 */
(function () {
  'use strict';
  if (window.__AWP_BOOT__) { return; }
  window.__AWP_BOOT__ = 1;

  var script = document.currentScript || document.querySelector('script[data-awp-href]');
  var selfUrl = (script && script.getAttribute && script.getAttribute('data-awp-href')) || '';
  var direct = !!(script && script.getAttribute && script.getAttribute('data-awp-direct'));
  var framed = false;
  try { framed = !!window.parent && window.parent !== window; } catch (e) { framed = true; }

  function send(msg) {
    if (!framed) { return false; }
    try {
      msg.awp = true;
      window.parent.postMessage(msg, '*');
      return true;
    } catch (e) {
      return false;
    }
  }

  function absolute(u) {
    if (!u) { return ''; }
    try { return new URL(u, document.baseURI).href; } catch (e) { return ''; }
  }

  /* ---------- proxy geometry ---------- */
  var proxyOrigin = '';
  var proxyHost = '';
  var proxyPrefix = '';
  var selfHost = '';
  try {
    var selfURL = new URL(selfUrl);
    proxyOrigin = selfURL.origin;
    proxyHost = selfURL.host;
    var m = new RegExp('^/p/([^/]+)/([^/]+)').exec(selfURL.pathname);
    if (m) { proxyPrefix = '/p/' + m[1] + '/'; selfHost = m[2]; }
  } catch (e) { proxyPrefix = ''; }

  function isProxyUrl(u) {
    return typeof u === 'string' && new RegExp('/p/[^/]+/[^/]+').test(u);
  }

  // proxyAll decides whether third-party URLs (CDNs, media, APIs) are pulled
  // through the proxy too. It defaults to on: a visitor whose own network cannot
  // reach the site needs the proxy for everything, not just the first document.
  // Turning it off (localStorage awp.proxyall = "0") keeps cross-site traffic
  // direct and saves proxy bandwidth.
  var proxyAll = true;
  try { proxyAll = localStorage.getItem('awp.proxyall') !== '0'; } catch (e) { proxyAll = true; }

  // mapURL moves an http(s) URL into the proxy path space. Root-relative URLs
  // (which the browser would resolve against the proxy origin) are the important
  // case: without this, a script calling fetch('/api/x') would talk to the proxy
  // itself. With proxyAll on, foreign hosts are proxied as well.
  function mapURL(raw) {
    if (!proxyPrefix || raw == null) { return raw; }
    var abs;
    // Resolve against this document's own proxy URL, never against
    // document.baseURI: some players call history.replaceState while the base is
    // still something else, and a relative path would then escape the /p/ space.
    try { abs = new URL(String(raw), selfUrl || document.baseURI).href; } catch (e) { return raw; }
    var u;
    try { u = new URL(abs); } catch (e) { return raw; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') { return raw; }
    var path = u.pathname || '/';
    var search = u.search || '';
    if (u.host === proxyHost) {
      if (path.indexOf(proxyPrefix) === 0) { return abs; }
      return proxyOrigin + proxyPrefix + selfHost + path + search;
    }
    if (u.host === selfHost) {
      return proxyOrigin + proxyPrefix + u.host + path + search;
    }
    if (proxyAll) {
      return proxyOrigin + proxyPrefix + u.host + path + search;
    }
    return raw;
  }

  /* ---------- title ---------- */
  var lastTitle = null;
  function reportTitle() {
    var t = document.title || '';
    if (t === lastTitle) { return; }
    lastTitle = t;
    send({ type: 'title', title: t });
  }

  function reportUrl() {
    var href = '';
    try { href = window.location.href; } catch (e) { href = ''; }
    if (!href || href.indexOf('about:') === 0) { return; }
    send({ type: 'url', url: href });
  }

  /* ---------- clicks ---------- */
  document.addEventListener('click', function (ev) {
    if (direct || !framed || ev.defaultPrevented) { return; }
    if (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) { return; }
    var el = ev.target;
    while (el && el.nodeType === 1) {
      if ((el.tagName === 'A' || el.tagName === 'AREA') && el.hasAttribute('href')) { break; }
      el = el.parentElement;
    }
    if (!el || el.nodeType !== 1) { return; }
    var raw = el.getAttribute('href') || '';
    if (!raw || raw.charAt(0) === '#') { return; }
    var low = raw.toLowerCase();
    if (low.indexOf('javascript:') === 0 || low.indexOf('mailto:') === 0 || low.indexOf('tel:') === 0) { return; }
    if (el.hasAttribute('download')) { return; }
    var full = absolute(raw);
    if (!full) { return; }
    ev.preventDefault();
    ev.stopPropagation();
    send({ type: 'nav', url: full, target: el.getAttribute('target') || '' });
  }, true);

  /* ---------- forms ---------- */
  document.addEventListener('submit', function (ev) {
    if (direct || !framed || ev.defaultPrevented) { return; }
    var form = ev.target;
    if (!form || form.tagName !== 'FORM') { return; }
    ev.preventDefault();
    ev.stopPropagation();

    var action = form.getAttribute('action') || selfUrl;
    var full = absolute(action);
    if (!full) { return; }
    if (!isProxyUrl(full)) { send({ type: 'nav', url: full }); return; }

    // Serialize the fields and hand them to the parent. The iframe never holds
    // the API key, so it cannot (and must not) perform the envelope request.
    var entries = [];
    try {
      var fd = new FormData(form);
      fd.forEach(function (v, k) { entries.push({ name: k, value: v }); });
    } catch (e) {}

    send({ type: 'pending', what: 'submit' });
    send({
      type: 'form',
      url: full,
      method: (form.getAttribute('method') || 'GET').toUpperCase(),
      enctype: (form.getAttribute('enctype') || 'application/x-www-form-urlencoded').toLowerCase(),
      entries: entries
    });
  }, true);

  /* ---------- window.open ---------- */
  if (!direct) {
    var nativeOpen = window.open;
    window.open = function (u) {
      if (framed && u) {
        var full = absolute(String(u));
        if (full) {
          send({ type: 'nav', url: full, target: '_blank' });
          return null;
        }
      }
      return nativeOpen.apply(window, arguments);
    };
  }

  /* ---------- websocket ----------
   *
   * Page scripts build sockets against the site they think they are on, e.g.
   * new WebSocket('wss://chat.example.com/live') or new WebSocket('/live').
   * The proxy speaks plain ws(s)://<proxy>/p/{hash}/{host}/path, so every URL
   * is mapped into that space before the native constructor sees it.
   */
  function wsScheme() {
    return proxyOrigin.indexOf('https:') === 0 ? 'wss' : 'ws';
  }

  function rewriteWS(raw) {
    if (!proxyPrefix) { return raw; }
    var abs;
    try { abs = new URL(String(raw), selfUrl || document.baseURI).href; } catch (e) { return raw; }
    var u;
    try { u = new URL(abs); } catch (e) { return raw; }
    var path = u.pathname || '/';
    var search = u.search || '';
    if (u.host === proxyHost && path.indexOf(proxyPrefix) === 0) {
      return wsScheme() + '://' + proxyHost + path + search;
    }
    if (u.host === proxyHost) {
      return wsScheme() + '://' + proxyHost + proxyPrefix + selfHost + path + search;
    }
    return wsScheme() + '://' + proxyHost + proxyPrefix + u.host + path + search;
  }

  var NativeWS = window.WebSocket;
  if (NativeWS && proxyPrefix) {
    var PatchedWS = function (url, protocols) {
      var target = rewriteWS(url);
      if (protocols === undefined) { return new NativeWS(target); }
      return new NativeWS(target, protocols);
    };
    PatchedWS.prototype = NativeWS.prototype;
    ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach(function (k) { PatchedWS[k] = NativeWS[k]; });
    window.WebSocket = PatchedWS;
  }

  /* ---------- network hooks (direct mode) ----------
   *
   * In direct mode the document really lives on the proxy origin, so a script
   * that builds a root-relative URL at runtime would address the proxy instead
   * of the site. Rewrite those, and same-site absolute URLs too.
   */
  if (direct && proxyPrefix) {
    var NativeFetch = window.fetch;
    if (typeof NativeFetch === 'function') {
      window.fetch = function (input, init) {
        var target = input;
        try {
          if (typeof input === 'string') {
            target = mapURL(input);
          } else if (input && typeof input === 'object' && typeof input.url === 'string') {
            var mapped = mapURL(input.url);
            if (mapped !== input.url) { target = new Request(mapped, input); }
          }
        } catch (e) { target = input; }
        return NativeFetch.call(window, target, init);
      };
    }
    if (window.XMLHttpRequest && XMLHttpRequest.prototype && XMLHttpRequest.prototype.open) {
      var xhrOpen = XMLHttpRequest.prototype.open;
      XMLHttpRequest.prototype.open = function (method, url) {
        var args = Array.prototype.slice.call(arguments);
        if (args.length > 1) { args[1] = mapURL(url); }
        return xhrOpen.apply(this, args);
      };
    }
    var NativeES = window.EventSource;
    if (typeof NativeES === 'function') {
      var PatchedES = function (url, conf) { return new NativeES(mapURL(url), conf); };
      PatchedES.prototype = NativeES.prototype;
      ['CONNECTING', 'OPEN', 'CLOSED'].forEach(function (k) { PatchedES[k] = NativeES[k]; });
      window.EventSource = PatchedES;
    }
    if (navigator.sendBeacon) {
      var nativeBeacon = navigator.sendBeacon;
      navigator.sendBeacon = function (url, data) { return nativeBeacon.call(navigator, mapURL(url), data); };
    }
  }

  /* ---------- history ---------- */
  ['pushState', 'replaceState'].forEach(function (name) {
    var orig = history[name];
    if (typeof orig !== 'function') { return; }
    history[name] = function (state, title, url) {
      var target = url;
      if (url && direct) { target = mapURL(String(url)); }
      var r = orig.call(history, state, title, target);
      if (url) {
        var full = absolute(String(url));
        if (full) { send({ type: 'url', url: direct ? mapURL(full) : full }); }
      }
      return r;
    };
  });

  /* ---------- meta refresh ---------- */
  function armRefresh() {
    var metas = document.querySelectorAll('meta[data-awp-refresh]');
    for (var i = 0; i < metas.length; i++) {
      (function (m) {
        var ms = parseInt(m.getAttribute('data-awp-refresh'), 10);
        var target = m.getAttribute('data-awp-url') || '';
        if (!target) { return; }
        setTimeout(function () {
          if (direct) {
            try { window.location.href = target; } catch (e) {}
            return;
          }
          send({ type: 'nav', url: target });
        }, isNaN(ms) ? 1000 : ms);
      })(metas[i]);
    }
  }

  /* ---------- title observer ---------- */
  function watchTitle() {
    reportTitle();
    var head = document.head;
    if (!head || typeof MutationObserver === 'undefined') { return; }
    var obs = new MutationObserver(reportTitle);
    obs.observe(head, { subtree: true, childList: true, characterData: true });
  }

  function start() {
    armRefresh();
    watchTitle();
    if (direct) { reportUrl(); }
    send({ type: 'ready', title: document.title || '', href: selfUrl });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start, { once: true });
  } else {
    start();
  }
  window.addEventListener('load', function () {
    armRefresh();
    reportTitle();
    if (direct) { reportUrl(); }
  });
})();
