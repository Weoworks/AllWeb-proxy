/*
 * web/boot.js - injected into every proxied document.
 *
 * It never sees the decryption key. It only translates user intent (click,
 * submit, meta refresh, window.open) into postMessage events for the parent
 * app, and can perform an envelope fetch on behalf of a form submission.
 */
(function () {
  'use strict';
  if (window.__AWP_BOOT__) { return; }
  window.__AWP_BOOT__ = 1;

  var script = document.currentScript || document.querySelector('script[data-awp-href]');
  var selfUrl = (script && script.getAttribute && script.getAttribute('data-awp-href')) || '';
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

  function isProxyUrl(u) {
    return typeof u === 'string' && /\/p\/[^\/]+\/[^\/]+/ .test(u);
  }

  function absolute(u) {
    if (!u) { return ''; }
    try { return new URL(u, document.baseURI).href; } catch (e) { return ''; }
  }

  /* ---------- title ---------- */
  var lastTitle = null;
  function reportTitle() {
    var t = document.title || '';
    if (t === lastTitle) { return; }
    lastTitle = t;
    send({ type: 'title', title: t });
  }

  /* ---------- clicks ---------- */
  document.addEventListener('click', function (ev) {
    if (!framed || ev.defaultPrevented) { return; }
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
    if (!framed || ev.defaultPrevented) { return; }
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

  /* ---------- websocket ----------
   *
   * Page scripts build sockets against the site they think they are on, e.g.
   * new WebSocket("wss://chat.example.com/live") or new WebSocket("/live").
   * The proxy speaks plain ws(s)://<proxy>/p/{hash}/{host}/path, so every URL
   * is mapped into that space before the native constructor sees it. The
   * iframe may have an opaque origin (sandboxed srcdoc), so the proxy origin is
   * taken from our own absolute URL instead of location.
   */
  var proxyOrigin = '';
  var proxyHost = '';
  var proxyPrefix = '';
  var selfHost = '';
  try {
    var selfURL = new URL(selfUrl);
    proxyOrigin = selfURL.origin;
    proxyHost = selfURL.host;
    var m = /^\/p\/([^\/]+)\/([^\/]+)/.exec(selfURL.pathname);
    if (m) { proxyPrefix = '/p/' + m[1] + '/'; selfHost = m[2]; }
  } catch (e) { proxyPrefix = ''; }

  function wsScheme() {
    return proxyOrigin.indexOf('https:') === 0 ? 'wss' : 'ws';
  }

  // rewriteWS maps any socket URL into the proxy's own path space.
  function rewriteWS(raw) {
    if (!proxyPrefix) { return raw; }
    var abs;
    try { abs = new URL(String(raw), selfUrl || document.baseURI).href; } catch (e) { return raw; }
    var u;
    try { u = new URL(abs); } catch (e) { return raw; }
    var path = u.pathname || '/';
    var search = u.search || '';
    if (u.host === proxyHost && path.indexOf(proxyPrefix) === 0) {
      return wsScheme() + '://' + proxyHost + path + search;    // already proxied
    }
    if (u.host === proxyHost) {
      // points at the proxy origin but outside the proxy prefix: a root-relative
      // URL, which belongs to the document's own upstream host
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

  /* ---------- history ---------- */
  ['pushState', 'replaceState'].forEach(function (name) {
    var orig = history[name];
    if (typeof orig !== 'function') { return; }
    history[name] = function (state, title, url) {
      var r = orig.apply(history, arguments);
      if (url) {
        var full = absolute(String(url));
        if (full) { send({ type: 'url', url: full }); }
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
        setTimeout(function () { send({ type: 'nav', url: target }); }, isNaN(ms) ? 1000 : ms);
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
  });
})();
