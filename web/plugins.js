// plugins.js — the in-page runtime for user installed scripts.
//
// The backend injects this file into every proxied HTML document with a
// data-awp-host attribute holding the upstream host. It reads the scripts the
// user installed in the shell (same origin in direct mode), matches them by
// host, and evaluates the sources in page context, in install order.
//
// Installed scripts live in localStorage under "awp.scripts":
//   [{ id, name, hosts: ["example.com"], source, enabled, order }]
//
// A script can rely on window.AWP_PLUGIN, which exposes:
//   host      the upstream host this document belongs to
//   ready(fn) run fn after DOMContentLoaded
//   log(msg)  record a line for the shell's log panel (via postMessage)
(function () {
  'use strict';

  var tag = document.currentScript;
  var host = (tag && tag.getAttribute('data-awp-host')) || '';
  var self = window.AWP_PLUGIN || {};

  function post(kind, data) {
    try {
      if (window.parent && window.parent !== window) {
        window.parent.postMessage({ type: 'awp-plugin', kind: kind, host: host, data: data }, '*');
      }
    } catch (e) {}
  }

  self.host = host;
  self.log = function (msg) { post('log', String(msg)); };
  self.ready = function (fn) {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', function () { try { fn(); } catch (e) { self.log('error: ' + e); } });
    } else {
      try { fn(); } catch (e) { self.log('error: ' + e); }
    }
  };
  window.AWP_PLUGIN = self;

  function matches(entry) {
    if (!entry || entry.enabled === false || !entry.source) { return false; }
    var hosts = entry.hosts || [];
    if (!hosts.length) { return false; }
    var h = host.toLowerCase();
    for (var i = 0; i < hosts.length; i++) {
      var p = String(hosts[i] || '').toLowerCase().trim();
      if (!p) { continue; }
      if (p === '*') { return true; }
      if (p.charAt(0) === '.') { p = p.slice(1); }
      if (h === p || h.slice(-(p.length + 1)) === '.' + p) { return true; }
    }
    return false;
  }

  function readScripts() {
    try {
      var raw = localStorage.getItem('awp.scripts');
      if (!raw) { return []; }
      var list = JSON.parse(raw);
      return Array.isArray(list) ? list : [];
    } catch (e) { return []; }
  }

  function run(entry) {
    try {
      // The source runs in page context, so it can reach the site's own globals.
      var el = document.createElement('script');
      el.textContent = entry.source + '\n//# sourceURL=awp-plugin-' + (entry.id || 'script') + '.js';
      (document.head || document.documentElement).appendChild(el);
      el.parentNode && el.parentNode.removeChild(el);
      post('ran', entry.id || entry.name || '');
    } catch (e) {
      post('error', (entry.id || '') + ': ' + e);
    }
  }

  // Liveness ping: the shell watches it to notice a document that reloaded
  // itself into a blank frame (a sandboxed about:srcdoc reload loses its body).
  function ping() {
    try { parent.postMessage({ type: 'awp-alive', host: host }, '*'); } catch (e) {}
  }
  ping();
  setInterval(ping, 1000);

  function start() {
    var list = readScripts();
    var ran = 0;
    for (var i = 0; i < list.length; i++) {
      if (matches(list[i])) { run(list[i]); ran++; }
    }
    post('done', { host: host, total: list.length, ran: ran });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
