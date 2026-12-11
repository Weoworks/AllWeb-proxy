/*
 * web/app.js - the frontend shell.
 *
 * Responsibilities:
 *   - keep a list of backends (base URL + shared key) in localStorage
 *   - ask the backend to mint a session hash for (uid, url)
 *   - fetch documents in envelope mode, decrypt them here, render in an iframe
 *   - follow redirects and form submissions reported by the injected bootstrap
 */
(function () {
  'use strict';

  var LS = {
    backends: 'awp.backends',
    active: 'awp.active',
    uid: 'awp.uid',
    trusted: 'awp.trusted',
    direct: 'awp.direct',
    proxyAll: 'awp.proxyall',
    verbose: 'awp.verbose'
  };

  var state = {
    backends: [],
    activeId: '',
    uid: '',
    trusted: false,
    direct: true,
    proxyAll: true,
    loadTimer: 0,
    fpPromise: null,
    cookieList: [],
    catalog: [],
    catalogBase: '',
    frameAlive: 0,
    frameWarned: false,
    frameWatchTimer: 0,
    swWait: {},
    directActive: false,
    info: {},
    suppressPush: false,
    verbose: false,
    session: null,
    history: [],
    hIndex: -1,
    current: null,
    schemes: {},
    logs: [],
    keyCache: {},
    share: null,
    sharePending: false,
    shareLast: null
  };

  function $(id) { return document.getElementById(id); }

  var el = {};
  function grab() {
    ['verLabel', 'backendSelect', 'manageBtn', 'settingsBtn', 'logBtn', 'backBtn', 'fwdBtn',
      'reloadBtn', 'newTabBtn', 'urlInput', 'goBtn', 'statusDot', 'statusText', 'modeBadge', 'hashBadge',
      'welcome', 'welcomeWarn', 'frame', 'logPanel', 'logBody', 'clearLogBtn', 'closeLogBtn',
      'manageModal', 'backendList', 'addBackendForm', 'useThisOriginBtn', 'settingsModal',
      'uidInput', 'trustedToggle', 'directToggle', 'proxyAllToggle', 'verboseToggle', 'saveSettingsBtn',
      'heroForm', 'heroInput', 'heroGoBtn', 'heroConsoleBtn', 'heroCryptoBtn',
      'heroManageBtn', 'brandHome', 'cryptoSection', 'consoleModal',
      'consoleBtn', 'cookieBtn', 'cookieModal', 'cookieMeta', 'cookieTable', 'cookieRefreshBtn',
      'cookiePullVaultBtn', 'cookieExportBtn', 'cookieClearBtn', 'cookieIO', 'cookieImportBtn',
      'shareCookies', 'shareCustom', 'shareCustomValue', 'shareCustomUnit', 'scriptsBtn',
      'shareHudCookie', 'shareMine', 'shareRefreshBtn', 'adminKey', 'adminLoadBtn', 'adminShares',
      'reaperBox', 'reaperEnabled', 'reaperIdle', 'reaperRemain', 'reaperSaveBtn', 'reaperRunBtn', 'reaperMeta',
      'guestBox', 'guestEnabled', 'guestMeta', 'scriptModal', 'scriptMeta', 'scriptUrl', 'scriptAddBtn',
      'scriptInstalled', 'scriptCatalog', 'scriptCatalogBtn',
      'reqMethod', 'reqPath', 'reqSendBtn', 'reqBody', 'reqMeta', 'reqOut',
      'previewUrl', 'previewBtn', 'previewOut', 'shareBadge', 'shareBanner',
      'shareBannerText', 'shareBtn', 'shareModal', 'shareTarget', 'shareTtl',
      'shareCreateBtn', 'shareResult', 'shareMeta', 'shareLink', 'shareCopyBtn',
      'shareOpenBtn', 'shareRevokeBtn', 'shareHud', 'shareHudHost'].forEach(function (id) {
        el[id] = $(id);
      });
  }

  /* ---------- storage ---------- */

  function readJSON(key, fallback) {
    try {
      var raw = localStorage.getItem(key);
      if (!raw) { return fallback; }
      return JSON.parse(raw);
    } catch (e) {
      return fallback;
    }
  }

  function writeJSON(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) {}
  }

  function randomId() {
    var bytes = new Uint8Array(9);
    if (window.crypto && crypto.getRandomValues) {
      crypto.getRandomValues(bytes);
    } else {
      for (var i = 0; i < bytes.length; i++) { bytes[i] = Math.floor(Math.random() * 256); }
    }
    return AWP.b64uEncode(bytes);
  }

  function loadState() {
    state.backends = readJSON(LS.backends, []);
    if (!Array.isArray(state.backends)) { state.backends = []; }
    state.activeId = localStorage.getItem(LS.active) || '';
    state.uid = localStorage.getItem(LS.uid) || '';
    if (!state.uid) {
      state.uid = 'u_' + randomId();
      localStorage.setItem(LS.uid, state.uid);
    }
    state.trusted = localStorage.getItem(LS.trusted) === '1';
    // Direct loading is the default: it is the only mode where a heavy SPA
    // (Google, YouTube) sees a real origin, real storage and real history.
    state.direct = localStorage.getItem(LS.direct) !== '0';
  state.proxyAll = localStorage.getItem(LS.proxyAll) !== '0';
    state.verbose = localStorage.getItem(LS.verbose) === '1';

    var qb = paramBase();
    if (qb) {
      var known = null;
      for (var i = 0; i < state.backends.length; i++) {
        if (trimBase(state.backends[i].base) === qb) { known = state.backends[i]; break; }
      }
      if (!known) {
        known = { id: randomId(), name: hostOf(qb), base: qb, key: '' };
        state.backends.push(known);
        writeJSON(LS.backends, state.backends);
      }
      state.activeId = known.id;
    } else if (!state.backends.length) {
      state.backends.push({
        id: randomId(),
        name: location.host || '本机',
        base: location.origin,
        key: ''
      });
      writeJSON(LS.backends, state.backends);
    }
    if (!state.activeId || !findBackend(state.activeId)) {
      state.activeId = state.backends[0].id;
      localStorage.setItem(LS.active, state.activeId);
    }
  }

  function findBackend(id) {
    for (var i = 0; i < state.backends.length; i++) {
      if (state.backends[i].id === id) { return state.backends[i]; }
    }
    return null;
  }

  function activeBackend() {
    return findBackend(state.activeId) || state.backends[0] || null;
  }

  function saveBackends() { writeJSON(LS.backends, state.backends); }

  /* ---------- ui helpers ---------- */

  function log(kind, msg) {
    var line = { t: Date.now(), kind: kind, msg: msg };
    state.logs.push(line);
    if (state.logs.length > 400) { state.logs.shift(); }
    if (!state.verbose && kind === 'debug') { return; }
    appendLogLine(line);
  }

  function appendLogLine(line) {
    if (!el.logBody) { return; }
    var div = document.createElement('div');
    var d = new Date(line.t);
    var pad = function (n) { return n < 10 ? '0' + n : String(n); };
    div.textContent = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()) +
      '  ' + line.msg;
    if (line.kind === 'err') { div.className = 'l-err'; }
    else if (line.kind === 'ok') { div.className = 'l-ok'; }
    else if (line.kind === 'warn') { div.className = 'l-warn'; }
    el.logBody.appendChild(div);
    while (el.logBody.childNodes.length > 400) { el.logBody.removeChild(el.logBody.firstChild); }
    el.logBody.scrollTop = el.logBody.scrollHeight;
  }

  function setStatus(text, kind) {
    el.statusText.textContent = text;
    el.statusDot.className = 'dot' + (kind ? ' ' + kind : '');
  }

  function setBadges(hash, mode) {
    el.hashBadge.textContent = hash ? ('#' + hash) : '';
    el.modeBadge.textContent = mode || '';
    el.modeBadge.className = 'badge' + (mode && mode.indexOf('同源') === 0 ? ' warn' : '');
  }

  // Home mode: the address bar leaves the chrome and sits in the middle of the
  // page, so the landing screen is one centred field instead of a toolbar.
  function setHomeMode(on) {
    document.body.classList.toggle('is-home', !!on);
  }

  function showWelcome(warn) {
    // A share visitor has nothing to set up: the link already picked the site.
    if (state.share || state.sharePending) {
      if (warn) { setStatus(warn, 'err'); }
      return;
    }
    el.welcome.classList.remove('hidden');
    el.frame.classList.add('hidden');
    setHomeMode(true);
    if (el.heroInput && el.urlInput && el.urlInput.value) {
      el.heroInput.value = el.urlInput.value;
    }
    if (warn) {
      el.welcomeWarn.textContent = warn;
      el.welcomeWarn.classList.remove('hidden');
    } else {
      el.welcomeWarn.classList.add('hidden');
    }
  }

  function hideWelcome() {
    el.welcome.classList.add('hidden');
    el.frame.classList.remove('hidden');
    setHomeMode(false);
  }

  function openModal(id) {
    var m = $(id);
    if (m) { m.classList.remove('hidden'); }
  }

  function closeModal(id) {
    var m = $(id);
    if (m) { m.classList.add('hidden'); }
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function trimBase(base) {
    return String(base || '').replace(/\/+$/, '');
  }

  // paramBase reads ?base=https://backend:18080 from the shell URL. That is how a
  // frontend-only deployment (--serve=frontend) is pointed at its backend.
  function paramBase() {
    var raw = '';
    try { raw = new URLSearchParams(location.search).get('base') || ''; } catch (e) { raw = ''; }
    raw = String(raw).trim();
    if (!raw) { return ''; }
    if (!/^https?:\/\//i.test(raw)) { raw = 'https://' + raw; }
    try {
      var u = new URL(raw);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') { return ''; }
      return trimBase(u.origin + u.pathname.replace(/\/+$/, ''));
    } catch (e) {
      return '';
    }
  }

  function hostOf(base) {
    try { return new URL(base).host; } catch (e) { return String(base); }
  }

  function humanSize(n) {
    if (n == null) { return ''; }
    if (n < 1024) { return n + ' B'; }
    if (n < 1024 * 1024) { return (n / 1024).toFixed(1) + ' KB'; }
    return (n / 1048576).toFixed(2) + ' MB';
  }

  /* ---------- api ---------- */

  function apiFetch(be, method, path, body) {
    var url = trimBase(be.base) + path;
    // A share visitor never holds the backend key, so we never send one.
    var headers = state.share ? {} : { 'X-Api-Key': be.key || '' };
    var init = { method: method, headers: headers, credentials: 'omit', cache: 'no-store' };
    if (body !== undefined && body !== null) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    return fetch(url, init).then(function (res) {
      return res.text().then(function (text) {
        var json = null;
        try { json = JSON.parse(text); } catch (e) { json = null; }
        if (!json) {
          throw new Error('后端返回了非 JSON 响应 (HTTP ' + res.status + ')');
        }
        if (!json.ok) {
          throw new Error(json.error || ('HTTP ' + res.status));
        }
        return json;
      });
    });
  }

  /* ---------- crypto ---------- */

  // credentialOf is the secret the envelope is derived from: the backend key
  // normally, the per-link secret for a share visitor.
  function credentialOf(be) {
    if (state.share) { return state.share.secret; }
    return (be && be.key) || '';
  }

  function envelopeKey(apiKey, hash) {
    var cacheKey = apiKey + '\u0000' + hash;
    if (!state.keyCache[cacheKey]) {
      state.keyCache[cacheKey] = AWP.deriveEnvelopeKey(apiKey, hash);
    }
    return state.keyCache[cacheKey];
  }

  function decodeText(bytes, contentType) {
    var charset = 'utf-8';
    var m = /charset\s*=\s*"?([\w-]+)"?/i.exec(contentType || '');
    if (m) { charset = m[1]; }
    try {
      return new TextDecoder(charset, { fatal: false }).decode(bytes);
    } catch (e) {
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    }
  }

  /* ---------- rendering ---------- */

  function sandboxAttr() {
    if (state.directActive) {
      // Direct mode serves the page from this very origin, so allow-same-origin
      // is required for it to work at all. Top navigation stays blocked, so a
      // proxied site cannot replace the shell with its own page.
      return 'allow-scripts allow-same-origin allow-forms allow-popups allow-modals allow-downloads allow-popups-to-escape-sandbox';
    }
    if (state.trusted) {
      return 'allow-scripts allow-same-origin allow-forms allow-popups allow-modals allow-downloads allow-top-navigation-by-user-activation';
    }
    return 'allow-scripts allow-forms allow-popups allow-modals allow-popups-to-escape-sandbox';
  }

  function applySandbox() {
    el.frame.setAttribute('sandbox', sandboxAttr());
  }

  function renderEnvelope(env, proxyUrl, opts) {
    opts = opts || {};
    state.directActive = false;
    var be = activeBackend();
    if (!be) { throw new Error('没有可用的后端'); }
    if (!state.session || state.session.hash !== env.hash) {
      state.session = { hash: env.hash, proxyBase: trimBase(be.base) + '/p/' + env.hash + '/' };
    }

    if (!env.ct) {
      var target = env.target || '';
      setStatus('二进制内容：' + (env.headers && env.headers['content-type'] || env.kind), 'ok');
      log('warn', '非文本内容 (' + env.kind + ')，静态链接 ' + target);
      showBinaryNotice(env, target);
      return;
    }

    var t0 = performance.now();
    var key = envelopeKey(credentialOf(be), env.hash);
    var aad = AWP.aadString(env.v, env.hash, env.kind, env.status, env.ts);
    var plain;
    try {
      plain = AWP.gcmDecrypt(key, AWP.b64uDecode(env.nonce), AWP.b64uDecode(env.ct), aad);
    } catch (e) {
      throw new Error('解密失败：' + e.message + '（密钥不匹配？）');
    }
    var ms = Math.round(performance.now() - t0);
    var ctype = (env.headers && env.headers['content-type']) || '';
    var text = decodeText(plain, ctype);

    var title = '';
    if (env.kind === 'html') {
      hideWelcome();
      // A sandboxed frame cannot read our localStorage, so the matching user
      // scripts are inlined into the document instead.
      text = injectPlugins(text, hostOf(env.url || ''));
      // A site that calls location.reload() inside about:srcdoc comes back as an
      // empty document, which looks like a blank page. The guard lets the shell
      // notice that the frame went silent.
      text = '<script>(function(){function p(){try{parent.postMessage({type:"awp-alive"},"*")}catch(e){}}p();setInterval(p,1000)})();<\/script>' + text;
      startFrameWatch();
      el.frame.srcdoc = text;
      var m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(text);
      if (m) { title = m[1].trim(); }
    } else {
      hideWelcome();
      el.frame.srcdoc = textDocument(env.kind, text);
      title = env.kind + ' · ' + (env.url || '');
    }

    state.current = {
      proxyUrl: proxyUrl,
      upstream: env.url || '',
      kind: env.kind,
      hash: env.hash
    };
    if (env.url) { rememberScheme(env.url); }
    updateShareHud();

    el.urlInput.value = env.url || '';
    setBadges(env.hash, state.trusted ? '同源模式' : '沙箱模式');
    setStatus(env.kind + ' · ' + humanSize(env.size) + ' · 解密 ' + ms + 'ms', 'ok');
    log('ok', '解密 ' + env.kind + ' ' + humanSize(env.size) + ' in ' + ms + 'ms  ' + (env.url || ''));

    if (opts.push) { pushHistory(proxyUrl, env.url || '', env.hash); }
    if (title) { document.title = title + ' - AllWebProxy'; }
    updateNavButtons();
  }

  function textDocument(kind, text) {
    var style = 'html,body{margin:0;background:#0e1116;color:#e6edf6;}' +
      'pre{margin:0;padding:16px;font:12.5px/1.6 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word;}';
    return '<!DOCTYPE html><html><head><meta charset="utf-8"><style>' + style +
      '</style></head><body><pre>' + escapeHtml(text) + '</pre></body></html>';
  }

  function showBinaryNotice(env, target) {
    hideWelcome();
    var body = '<!DOCTYPE html><html><head><meta charset="utf-8"></head><body>' +
      '<div style="font:14px sans-serif;padding:24px;color:#e6edf6;background:#0e1116">' +
      '<h3>这是一个非文本资源</h3><p>类型：' + escapeHtml(env.headers && env.headers['content-type'] || env.kind) + '</p>' +
      '<p><a style="color:#4f7cff" href="' + escapeHtml(target) + '" target="_blank" rel="noreferrer">在新标签页打开静态链接</a></p>' +
      '</body></html>';
    el.frame.srcdoc = body;
  }

  function rememberScheme(upstream) {
    try {
      var u = new URL(upstream);
      state.schemes[u.host] = u.protocol.replace(':', '');
    } catch (e) {}
  }

  /* ---------- navigation ---------- */

  function pushHistory(proxyUrl, upstream, hash) {
    if (state.hIndex < state.history.length - 1) {
      state.history = state.history.slice(0, state.hIndex + 1);
    }
    state.history.push({ proxyUrl: proxyUrl, upstream: upstream, hash: hash });
    state.hIndex = state.history.length - 1;
  }

  function updateNavButtons() {
    el.backBtn.disabled = state.hIndex <= 0;
    el.fwdBtn.disabled = state.hIndex >= state.history.length - 1;
  }

  function isProxyUrl(url) {
    var be = activeBackend();
    if (!be || !state.session) { return false; }
    var prefix = trimBase(be.base) + '/p/' + state.session.hash + '/';
    return String(url).indexOf(prefix) === 0;
  }

  // guessScheme mirrors the backend heuristic so the address bar shows the same
  // scheme the proxy will actually try: 443 -> https, 80 or any other explicit
  // port -> http, no port -> https.
  function guessScheme(host) {
    var m = /:(\d+)$/.exec(String(host || ''));
    if (!m) { return 'https'; }
    var port = parseInt(m[1], 10);
    if (port === 443) { return 'https'; }
    if (port > 0) { return 'http'; }
    return 'https';
  }

  function proxyToUpstream(url) {
    try {
      var u = new URL(url);
      var parts = u.pathname.split('/');
      // ['', 'p', hash, host, ...rest]
      if (parts.length < 4 || parts[1] !== 'p') { return url; }
      var host = parts[3];
      var rest = parts.slice(4).join('/');
      var scheme = state.schemes[host] || guessScheme(host);
      return scheme + '://' + host + '/' + rest + (u.search || '') + (u.hash || '');
    } catch (e) {
      return url;
    }
  }

  // envelopeRequest performs one envelope round trip and returns the parsed JSON.
  // The API key never leaves the top-level app: the iframe only reports intents.
  function envelopeRequest(be, url, init) {
    init = init || {};
    var headers = {};
    var src = init.headers || {};
    for (var k in src) { if (Object.prototype.hasOwnProperty.call(src, k)) { headers[k] = src[k]; } }
    headers['X-Awp-Mode'] = 'envelope';
    headers['X-Awp-Uid'] = state.uid;
    if (state.share) {
      headers['X-Awp-Share'] = state.share.secret;
    } else {
      headers['X-Api-Key'] = be.key;
    }

    return fetch(url, {
      method: init.method || 'GET',
      body: init.body,
      headers: headers,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'follow'
    }).then(function (res) {
      return res.text().then(function (text) {
        var env = null;
        try { env = JSON.parse(text); } catch (e) { env = null; }
        if (!env) {
          throw new Error('后端返回了非 JSON 响应 (HTTP ' + res.status + ')：' + text.slice(0, 160));
        }
        if (!env.ok) {
          throw new Error(env.error || ('HTTP ' + res.status));
        }
        return env;
      });
    });
  }

  function handleEnvelope(env, proxyUrl, opts, depth) {
    opts = opts || {};
    depth = depth || 0;
    if (env.kind === 'redirect') {
      log('debug', '跳转 → ' + env.target);
      if (!env.redirect) { return Promise.reject(new Error('跳转缺少目标')); }
      return loadProxyUrl(env.redirect, { push: opts.push, depth: depth + 1 });
    }
    renderEnvelope(env, proxyUrl, opts);
    return Promise.resolve(env);
  }

  // useDirect decides whether a proxy URL is loaded by the browser itself
  // (direct mode) or fetched and decrypted here (envelope mode). The server
  // advertises which document modes it accepts via /api/info.
  function useDirect() {
    var be = activeBackend();
    var info = be && state.info[be.id];
    if (info && info.documents === 'direct') { return true; }
    if (info && info.documents === 'envelope') { return false; }
    return !!state.direct;
  }

  function fetchInfo(be) {
    if (!be || !be.key || state.share) { return Promise.resolve(null); }
    return rawRequest(be, 'GET', '/api/info', null).then(function (res) {
      if (res.json && res.json.ok) { state.info[be.id] = res.json; }
      return res.json;
    }).catch(function () { return null; });
  }

  // loadDirect hands the proxy URL to the iframe and lets the browser do the
  // rest: real origin, real cookies, real navigation. The shell only mirrors
  // the address bar and keeps its own history list.
  // ensureServiceWorker registers the direct-mode worker (/sw.js) on the origin
  // that actually serves /p/. Without it a page's runtime root-relative URLs
  // ("/s/desktop/.../base.js") would hit the shell, and heavy sites would render
  // an empty frame. Registration is best effort: on http, on a self-signed
  // certificate the visitor has not trusted, or on a cross-origin backend it
  // simply resolves to null and direct mode keeps working the old way.
  function ensureServiceWorker(be) {
    if (!be || !navigator.serviceWorker || !navigator.serviceWorker.register) { return Promise.resolve(null); }
    var base = trimBase(be.base);
    if (base.indexOf(location.origin) !== 0) { return Promise.resolve(null); }
    if (state.swWait[base]) { return state.swWait[base]; }
    var p = new Promise(function (resolve) {
      var done = false;
      function finish() {
        if (done) { return; }
        done = true;
        resolve(navigator.serviceWorker.controller ? 'controlled' : 'registered');
      }
      // A worker that never activates must not block navigation forever.
      setTimeout(finish, 1500);
      navigator.serviceWorker.register(base + '/sw.js', { scope: '/' })
        .then(function () { return navigator.serviceWorker.ready; })
        .then(finish, finish);
    });
    state.swWait[base] = p;
    return p;
  }

  function loadDirect(proxyUrl, opts) {
    opts = opts || {};
    var be = activeBackend();
    if (!be) { return Promise.reject(new Error('没有可用的后端')); }
    hideWelcome();
    state.directActive = true;
    var hash = '';
    try {
      var parts = new URL(proxyUrl).pathname.split('/');
      if (parts.length > 2 && parts[1] === 'p') { hash = parts[2]; }
    } catch (e) {}
    if (hash && (!state.session || state.session.hash !== hash)) {
      state.session = { hash: hash, proxyBase: trimBase(be.base) + '/p/' + hash + '/' };
    }
    state.current = { proxyUrl: proxyUrl, upstream: proxyToUpstream(proxyUrl), kind: 'direct', hash: hash };
    if (state.current.upstream) { rememberScheme(state.current.upstream); }
    state.suppressPush = !opts.push;
    applySandbox();
    setStatus('直连加载…', 'busy');
    // A site can keep a subresource hanging forever (media players, long polls),
    // and then the frame's load event never fires. Do not leave the status stuck.
    clearTimeout(state.loadTimer);
    state.loadTimer = setTimeout(function () {
      var t = el.statusText.textContent || '';
      if (t.indexOf('直连加载') === 0) { setStatus('直连 · 已渲染（部分资源较慢）', 'ok'); }
    }, 6000);
    el.frame.removeAttribute('srcdoc');
    el.frame.src = proxyUrl;
    el.urlInput.value = state.current.upstream;
    setBadges(hash, '直连模式');
    updateShareHud();
    updateNavButtons();
    if (opts.push) { pushHistory(proxyUrl, state.current.upstream, hash); }
    log('debug', '直连 ' + proxyUrl);
    return Promise.resolve(null);
  }

  // onFrameLoad keeps the address bar and history in sync with the document the
  // browser just loaded inside the iframe.
  // syncShareCookies pulls the site's current cookies back into the visitor's
  // browser after a page load, so the next visit can restore them.
  var lastShareSync = 0;
  function syncShareCookies() {
    if (!state.share || !state.session) { return; }
    var now = Date.now();
    if (now - lastShareSync < 4000) { return; }
    lastShareSync = now;
    var host = String(state.share.host || '');
    try {
      if (state.current && state.current.upstream) { host = new URL(state.current.upstream).host; }
    } catch (e) {}
    cookiesOf(state.session.hash).then(function (res) {
      if (res && res.cookies) { vaultRemember(activeBackend(), host, res.cookies); }
    }).catch(function () {});
  }

  function onFrameLoad() {
    syncShareCookies();
    if (!state.directActive) { return; }
    clearTimeout(state.loadTimer);
    var win = null;
    var href = '';
    try { win = el.frame.contentWindow; href = win.location.href; } catch (e) { href = ''; }
    if (!href || href.indexOf('about:') === 0) {
      // Cross-origin backend (--serve=frontend pointing at a remote --serve=backend):
      // the frame is not readable, so in-page navigation arrives by postMessage and
      // all we can report here is that the document finished loading.
      if (!href) { setStatus('直连 · 已加载（跨域后端）', 'ok'); }
      return;
    }
    var be = activeBackend();
    var prefix = (be ? trimBase(be.base) : location.origin) + '/p/';
    if (href.indexOf(prefix) < 0) {
      // The document ended up outside the proxy path space (a script wrote a URL
      // that resolved against the wrong base). Do not copy that dead URL into the
      // address bar; the page keeps working, and the next real navigation fixes it.
      return;
    }
    var upstream = proxyToUpstream(href);
    var hash = (state.current && state.current.hash) || '';
    state.current = { proxyUrl: href, upstream: upstream, kind: 'direct', hash: hash };
    el.urlInput.value = upstream;
    if (state.suppressPush) {
      state.suppressPush = false;
    } else if (!state.history.length || state.history[state.hIndex].proxyUrl !== href) {
      pushHistory(href, upstream, hash);
    }
    updateNavButtons();
    var size = '';
    try {
      var nav = win.performance.getEntriesByType('navigation')[0];
      if (nav && nav.encodedBodySize) { size = humanSize(nav.encodedBodySize); }
    } catch (e) {}
    var kind = 'html';
    try { kind = String(win.document.contentType || 'text/html').split('/').pop(); } catch (e) {}
    setStatus('直连 · ' + kind + (size ? ' · ' + size : ''), 'ok');
    try {
      if (win.document.title) { document.title = win.document.title + ' - AllWebProxy'; }
    } catch (e) {}
    updateShareHud();
  }

  function loadProxyUrl(proxyUrl, opts) {
    opts = opts || {};
    var be = activeBackend();
    if (!be) { return Promise.reject(new Error('没有可用的后端')); }
    if (state.share && state.session) {
      // Hand the site whatever this browser already kept for it (per link, or
      // per host when the admin allows carrying cookies between links).
      var upHost = "";
      try { upHost = new URL(proxyUrl).pathname.split('/')[3] || ""; } catch (e) {}
      pushVaultCookies(state.session.hash, upHost || state.share.host);
    }
    if (useDirect()) {
      var be = activeBackend();
      return ensureServiceWorker(be).then(function () {
        return loadDirect(proxyUrl, opts);
      }, function () {
        return loadDirect(proxyUrl, opts);
      });
    }
    var depth = opts.depth || 0;
    if (depth > 12) { return Promise.reject(new Error('跳转次数过多，已中止')); }
    setStatus('加载中…', 'busy');

    return envelopeRequest(be, proxyUrl).then(function (env) {
      return handleEnvelope(env, proxyUrl, opts, depth);
    });
  }

  // submitForm replays a form the user submitted inside the iframe. The iframe
  // never holds the key, so it hands the serialized fields to us instead.
  function submitForm(msg) {
    var be = activeBackend();
    if (!be) { return; }
    var url = String(msg.url || '');
    if (!url) { return; }
    var method = String(msg.method || 'GET').toUpperCase();
    var enc = String(msg.enctype || '').toLowerCase();
    var entries = msg.entries || [];
    var init = { method: method === 'HEAD' ? 'GET' : method };
    var i, e;

    if (method === 'GET' || method === 'HEAD') {
      var q = new URLSearchParams();
      for (i = 0; i < entries.length; i++) {
        e = entries[i];
        if (typeof e.value === 'string') { q.append(e.name, e.value); }
      }
      var qs = q.toString();
      if (qs) { url += (url.indexOf('?') >= 0 ? '&' : '?') + qs; }
    } else {
      var hasFile = false;
      for (i = 0; i < entries.length; i++) {
        if (typeof entries[i].value !== 'string') { hasFile = true; }
      }
      if (enc.indexOf('multipart') === 0 || hasFile) {
        var fd = new FormData();
        for (i = 0; i < entries.length; i++) { fd.append(entries[i].name, entries[i].value); }
        init.body = fd;
      } else {
        var form = new URLSearchParams();
        for (i = 0; i < entries.length; i++) { form.append(entries[i].name, entries[i].value); }
        init.body = form.toString();
        init.headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
      }
    }

    setStatus('提交表单…', 'busy');
    log('debug', '提交表单 ' + method + ' ' + url);
    envelopeRequest(be, url, init).then(function (env) {
      return handleEnvelope(env, url, { push: true }, 0);
    }).catch(function (err) {
      setStatus('提交失败: ' + err.message, 'err');
      log('err', '表单提交失败: ' + err.message);
    });
  }

  function openUrl(raw) {
    if (state.share) { return openShareUrl(raw); }
    var be = activeBackend();
    if (!be) {
      showWelcome('还没有配置后端，请先在「管理」里添加一个后端和密钥。');
      return Promise.reject(new Error('没有可用的后端'));
    }
    if (!be.key) {
      showWelcome('后端「' + be.name + '」还没有填写密钥，请打开「管理」补上。');
      return Promise.reject(new Error('后端密钥为空'));
    }
    var url = String(raw || '').trim();
    if (!url) { return Promise.reject(new Error('请输入网址')); }
    setStatus('创建会话…', 'busy');
    log('debug', 'POST /api/session  ' + url);

    return fingerprintOf().then(function (fp) {
      return apiFetch(be, 'POST', '/api/session', { uid: state.uid, url: url, fp: fp });
    }).then(function (res) {
      state.session = { hash: res.hash, proxyBase: res.proxyBase };
      // Seed the fresh session with the cookies this browser already knows for
      // that host (they live encrypted in localStorage, not on the server).
      pushVaultCookies(res.hash, res.host);
      log('ok', '会话 ' + res.hash + ' → ' + res.url);
      setBadges(res.hash, state.trusted ? '同源模式' : '沙箱模式');
      return loadProxyUrl(res.entry, { push: true });
    }).catch(function (err) {
      setStatus('失败: ' + err.message, 'err');
      log('err', err.message);
      throw err;
    });
  }

  function handleNav(url) {
    if (isProxyUrl(url)) {
      loadProxyUrl(url, { push: true }).catch(function (err) {
        setStatus('失败: ' + err.message, 'err');
        log('err', err.message);
      });
      return;
    }
    var upstream = proxyToUpstream(url);
    openUrl(upstream).catch(function () {});
  }

  /* ---------- messages from the iframe ---------- */

  function onMessage(ev) {
    var d = ev.data;
    if (!d || d.awp !== true) { return; }
    if (el.frame.contentWindow && ev.source !== el.frame.contentWindow) { return; }

    switch (d.type) {
      case 'nav':
        log('debug', 'iframe 导航请求 ' + d.url);
        handleNav(d.url);
        break;
      case 'form':
        submitForm(d);
        break;
      case 'url':
        var upstream = proxyToUpstream(d.url);
        el.urlInput.value = upstream;
        if (state.directActive && state.current) { state.current.upstream = upstream; }
        updateShareHud();
        break;
      case 'title':
        if (d.title) { document.title = d.title + ' - AllWebProxy'; }
        break;
      case 'ready':
        log('debug', 'iframe 就绪');
        break;
      case 'pending':
        setStatus('提交中…', 'busy');
        break;
      case 'error':
        setStatus('iframe 错误: ' + d.error, 'err');
        log('err', d.error);
        break;
    }
  }

  /* ---------- backend manager ---------- */

  function renderBackends() {
    el.backendSelect.innerHTML = '';
    state.backends.forEach(function (be) {
      var opt = document.createElement('option');
      opt.value = be.id;
      opt.textContent = be.name + (be.key ? '' : ' (无密钥)');
      if (be.id === state.activeId) { opt.selected = true; }
      el.backendSelect.appendChild(opt);
    });

    el.backendList.innerHTML = '';
    state.backends.forEach(function (be) {
      var row = document.createElement('div');
      row.className = 'backend-row' + (be.id === state.activeId ? ' active' : '');

      var info = document.createElement('div');
      var name = document.createElement('div');
      name.className = 'backend-name';
      name.textContent = be.name + (be.id === state.activeId ? ' · 当前' : '');
      var meta = document.createElement('div');
      meta.className = 'backend-meta';
      meta.textContent = trimBase(be.base) + '   key=' + (be.key ? maskKey(be.key) : '(未设置)');
      info.appendChild(name);
      info.appendChild(meta);

      var actions = document.createElement('div');
      actions.className = 'backend-actions';

      var status = document.createElement('span');
      status.className = 'backend-status';

      var testBtn = document.createElement('button');
      testBtn.className = 'btn ghost small';
      testBtn.type = 'button';
      testBtn.textContent = '测试';
      testBtn.onclick = function () {
        status.className = 'backend-status';
        status.textContent = '测试中…';
        apiFetch(be, 'POST', '/api/verify', {}).then(function (r) {
          status.className = 'backend-status ok';
          status.textContent = '可用 · v' + r.version;
        }).catch(function (err) {
          status.className = 'backend-status err';
          status.textContent = '失败: ' + err.message;
        });
      };

      var useBtn = document.createElement('button');
      useBtn.className = 'btn ghost small';
      useBtn.type = 'button';
      useBtn.textContent = '设为当前';
      useBtn.onclick = function () {
        state.activeId = be.id;
        localStorage.setItem(LS.active, be.id);
        renderBackends();
        showWelcomeIfNeeded();
      };

      var editBtn = document.createElement('button');
      editBtn.className = 'btn ghost small';
      editBtn.type = 'button';
      editBtn.textContent = '改密钥';
      editBtn.onclick = function () {
        var v = window.prompt('输入该后端的密钥', be.key || '');
        if (v === null) { return; }
        be.key = v.trim();
        saveBackends();
        renderBackends();
        showWelcomeIfNeeded();
      };

      var delBtn = document.createElement('button');
      delBtn.className = 'btn ghost small danger';
      delBtn.type = 'button';
      delBtn.textContent = '删除';
      delBtn.onclick = function () {
        if (!window.confirm('删除后端「' + be.name + '」？')) { return; }
        state.backends = state.backends.filter(function (x) { return x.id !== be.id; });
        if (state.activeId === be.id) {
          state.activeId = state.backends.length ? state.backends[0].id : '';
          localStorage.setItem(LS.active, state.activeId);
        }
        saveBackends();
        renderBackends();
        showWelcomeIfNeeded();
      };

      actions.appendChild(status);
      actions.appendChild(testBtn);
      actions.appendChild(useBtn);
      actions.appendChild(editBtn);
      actions.appendChild(delBtn);

      row.appendChild(info);
      row.appendChild(actions);
      el.backendList.appendChild(row);
    });
  }

  function maskKey(key) {
    if (!key) { return ''; }
    if (key.length <= 10) { return key.slice(0, 2) + '***'; }
    return key.slice(0, 6) + '…' + key.slice(-4);
  }

  function showWelcomeIfNeeded() {
    if (state.share || state.sharePending) { return; }
    var be = activeBackend();
    if (!be) {
      showWelcome('还没有配置后端，请先在「管理」里添加一个后端和密钥。');
      return;
    }
    if (!be.key) {
      showWelcome('后端「' + be.name + '」还没有填写密钥，请打开「管理」补上。');
      return;
    }
    if (!state.current) { showWelcome(''); }
  }

  /* ---------- share mode ----------
   *
   * A share link opens this page with window.__AWP_SHARE__ already set: the
   * visitor holds a per-link secret instead of the backend key, and the backend
   * only lets that session reach the shared host and its subdomains.
   */

  function shareAllows(host) {
    if (!state.share) { return true; }
    var h = String(host || "").toLowerCase();
    var scope = String(state.share.host || "").toLowerCase();
    if (!h) { return false; }
    if (h === scope) { return true; }
    if (scope.indexOf(":") >= 0) { return false; }
    return h.slice(-(scope.length + 1)) === "." + scope;
  }

  function absoluteUrl(raw) {
    var s = String(raw || "").trim();
    if (!s) { return null; }
    if (s.indexOf("://") < 0) { s = "https://" + s; }
    try { return new URL(s); } catch (e) { return null; }
  }

  // shareProxyUrl builds a proxy URL for a target inside the share scope. The
  // hash is fixed by the grant, so no backend round trip is needed.
  function shareProxyUrl(u) {
    var base = (state.session && state.session.proxyBase) || "";
    return base + u.host + (u.pathname || "/") + (u.search || "");
  }

  // shareTtlSeconds turns the picker into seconds; 0 means "never expires".
  function shareTtlSeconds() {
    var raw = String(el.shareTtl.value || "");
    if (raw === "custom") {
      var n = parseInt(el.shareCustomValue.value, 10);
      if (!(n > 0)) { n = 1; }
      var unit = el.shareCustomUnit.value === "day" ? 86400 : 3600;
      var max = el.shareCustomUnit.value === "day" ? 365 : 8760;
      if (n > max) { n = max; el.shareCustomValue.value = String(max); }
      return n * unit;
    }
    var v = parseInt(raw, 10);
    return isNaN(v) ? 86400 : v;
  }

  function shareExpiryText(sec) {
    if (sec === 0) { return "永不过期"; }
    if (!sec) { return "未知"; }
    try { return new Date(sec * 1000).toLocaleString(); } catch (e) { return String(sec); }
  }

  function openShareUrl(raw) {
    var u = absoluteUrl(raw);
    if (!u) {
      setStatus("无法识别的网址", "err");
      return Promise.reject(new Error("无法识别的网址"));
    }
    if (!shareAllows(u.host)) {
      var msg = "分享链接只允许访问 " + state.share.host + " 及其子域";
      setStatus(msg, "err");
      log("warn", msg + "：" + u.host);
      return Promise.reject(new Error(msg));
    }
    return loadProxyUrl(shareProxyUrl(u), { push: true }).catch(function (err) {
      setStatus("失败: " + err.message, "err");
      log("err", err.message);
      throw err;
    });
  }

  // The share view hides the whole shell, so this floating pill is the only
  // place a visitor can read where they are. Track the host of whatever page is
  // on screen, not the host the link was minted for: a shared site may hop to a
  // sibling host inside its own scope.
  function updateShareHud() {
    if (!state.share || !el.shareHudHost) { return; }
    var host = "";
    if (state.current && state.current.upstream) {
      try { host = new URL(state.current.upstream).host; } catch (e) { host = ""; }
    }
    el.shareHudHost.textContent = host || state.share.host || "";
  }

  function enterShare(payload) {
    var s = payload.share || {};
    state.sharePending = false;
    state.share = {
      token: s.token || "",
      secret: s.secret || "",
      expiresAt: s.expiresAt || 0,
      host: s.host || "",
      url: s.url || "",
      // The link owner is not the visitor: keep the visitor's own uid (already
      // in localStorage) and remember the owner separately for display only.
      ownerUid: payload.uid || "",
      id: payload.shareId || "",
      guest: payload.guest !== false
    };
    state.session = { hash: payload.hash, proxyBase: payload.proxyBase, share: true };
    // One synthetic backend keeps the rest of the shell unchanged; nothing is
    // written to localStorage, so the visitor keeps their own backends.
    state.backends = [{ id: "share", name: "分享 · " + state.share.host, base: location.origin, key: "" }];
    state.activeId = "share";
    document.body.classList.add("is-share");
    if (el.shareBadge) {
      el.shareBadge.hidden = false;
      el.shareBadge.textContent = "分享模式";
    }
    if (el.shareBanner && el.shareBannerText) {
      el.shareBanner.hidden = false;
      el.shareBannerText.textContent = "只可访问 " + state.share.host +
        " 及其子域 · 有效期至 " + shareExpiryText(state.share.expiresAt) +
        (state.share.guest ? " · 可离开本站点" : "");
    }
    if (el.shareHud) {
      el.shareHud.title = "只可访问 " + state.share.host + " 及其子域 · 有效期至 " +
        shareExpiryText(state.share.expiresAt);
    }
    updateShareHud();
    // Seed the shared session with what this browser already kept for the site.
    pushVaultCookies(payload.hash, state.share.host);
    if (el.uidInput) { el.uidInput.disabled = true; }
    hideWelcome();
    setBadges(payload.hash, "分享模式");
    log("ok", "分享模式 · " + state.share.host + " · 到期 " + shareExpiryText(state.share.expiresAt));
    return loadProxyUrl(payload.entry, { push: true });
  }

  /* ---------- backend console ----------
   *
   * A thin, honest window onto the backend API: the frontend sends the shared
   * key, the backend answers, and the raw status / timing / bytes / JSON are
   * rendered back to the user. Nothing here is simulated.
   */

  function consoleTarget() {
    var be = activeBackend();
    if (!be) { throw new Error('还没有配置后端'); }
    if (!be.key) { throw new Error('后端「' + be.name + '」没有密钥'); }
    return be;
  }

  // rawRequest never throws on 4xx/5xx: the console must show what came back.
  function rawRequest(be, method, path, body) {
    var headers = { 'X-Api-Key': be.key || '' };
    var init = { method: method, headers: headers, credentials: 'omit', cache: 'no-store' };
    if (body) {
      headers['Content-Type'] = 'application/json';
      init.body = body;
    }
    var t0 = performance.now();
    return fetch(trimBase(be.base) + path, init).then(function (res) {
      return res.text().then(function (text) {
        var json = null;
        try { json = JSON.parse(text); } catch (e) { json = null; }
        return {
          method: method,
          path: path,
          status: res.status,
          ok: res.ok,
          ms: Math.round(performance.now() - t0),
          bytes: text.length,
          text: text,
          json: json
        };
      });
    });
  }

  function jsonHtml(value) {
    var out = [];
    (function walk(v, pad) {
      var next = pad + '  ';
      if (v === null) { out.push('<span class="b">null</span>'); return; }
      var t = typeof v;
      if (t === 'string') { out.push('<span class="s">"' + escapeHtml(v) + '"</span>'); return; }
      if (t === 'number') { out.push('<span class="n">' + String(v) + '</span>'); return; }
      if (t === 'boolean') { out.push('<span class="b">' + String(v) + '</span>'); return; }
      if (Array.isArray(v)) {
        if (!v.length) { out.push('[]'); return; }
        out.push('[\n');
        v.forEach(function (item, i) {
          out.push(next);
          walk(item, next);
          out.push(i < v.length - 1 ? ',\n' : '\n');
        });
        out.push(pad + ']');
        return;
      }
      var keys = Object.keys(v);
      if (!keys.length) { out.push('{}'); return; }
      out.push('{\n');
      keys.forEach(function (k, i) {
        out.push(next + '<span class="k">"' + escapeHtml(k) + '"</span>: ');
        walk(v[k], next);
        out.push(i < keys.length - 1 ? ',\n' : '\n');
      });
      out.push(pad + '}');
    })(value, '');
    return out.join('');
  }

  function sessionsTable(list) {
    if (!list.length) { return '<span class="k">还没有会话</span>'; }
    var rows = list.map(function (s) {
      var exp = new Date(s.expiresAt * 1000);
      return '<tr><td class="mono">' + escapeHtml(s.hash) + '</td>' +
        '<td class="mono">' + escapeHtml(s.uid || '') + '</td>' +
        '<td class="mono">' + escapeHtml(s.url || '') + '</td>' +
        '<td>' + (s.hits == null ? '' : s.hits) + '</td>' +
        '<td class="mono">' + escapeHtml(exp.toLocaleString()) + '</td></tr>';
    }).join('');
    return '<table class="console-table"><thead><tr><th>hash</th><th>uid</th><th>网址</th>' +
      '<th>命中</th><th>过期</th></tr></thead><tbody>' + rows + '</tbody></table>';
  }

  function renderConsole(res) {
    el.reqMeta.className = 'console-meta ' + (res.ok ? 'ok' : 'err');
    el.reqMeta.textContent = res.method + ' ' + res.path + ' · HTTP ' + res.status + ' · ' +
      res.ms + 'ms · ' + humanSize(res.bytes);
    if (res.json && Array.isArray(res.json.sessions)) {
      el.reqOut.innerHTML = sessionsTable(res.json.sessions);
      return;
    }
    if (res.json) {
      el.reqOut.innerHTML = jsonHtml(res.json);
      return;
    }
    el.reqOut.textContent = res.text.slice(0, 8000);
  }

  function consoleFail(err) {
    el.reqMeta.className = 'console-meta err';
    el.reqMeta.textContent = '请求失败：' + err.message;
    el.reqOut.textContent = '';
  }

  function sendConsole(method, path, body) {
    var be;
    try { be = consoleTarget(); } catch (e) { consoleFail(e); return; }
    el.reqMeta.className = 'console-meta';
    el.reqMeta.textContent = '请求中…';
    rawRequest(be, method, path, body).then(renderConsole).catch(consoleFail);
  }

  function presetSession() {
    var target = el.urlInput.value.trim() || 'https://example.com';
    var body = JSON.stringify({ uid: state.uid, url: target });
    el.reqMethod.value = 'POST';
    el.reqPath.value = '/api/session';
    el.reqBody.value = body;
    sendConsole('POST', '/api/session', body);
  }

  function openConsole() {
    if (state.share) {
      setStatus('分享模式下不开放后端控制台', 'err');
      return;
    }
    openModal('consoleModal');
    if (!el.reqOut.innerHTML) { sendConsole('GET', '/api/info'); }
  }

  // runPreview shows the whole content path end to end: mint a session, fetch
  // the document in envelope mode, decrypt it locally, print what came out.
  function runPreview() {
    var be;
    try { be = consoleTarget(); } catch (e) { el.previewOut.textContent = e.message; return; }
    var raw = el.previewUrl.value.trim();
    if (!raw) { el.previewOut.textContent = '请输入网址'; return; }
    el.previewOut.textContent = '请求中…';

    apiFetch(be, 'POST', '/api/session', { uid: state.uid, url: raw }).then(function (res) {
      return envelopeRequest(be, res.entry).then(function (env) {
        var info = [];
        info.push('hash      ' + res.hash);
        info.push('upstream  ' + (env.url || res.url));
        info.push('kind      ' + env.kind + ' · status ' + env.status);
        var body = '';
        if (!env.ct) {
          info.push('body      非文本，静态链接 ' + (env.target || ''));
        } else {
          var t0 = performance.now();
          var key = envelopeKey(be.key, env.hash);
          var aad = AWP.aadString(env.v, env.hash, env.kind, env.status, env.ts);
          var plain = AWP.gcmDecrypt(key, AWP.b64uDecode(env.nonce), AWP.b64uDecode(env.ct), aad);
          var ms = Math.round(performance.now() - t0);
          var ctype = (env.headers && env.headers['content-type']) || '';
          body = decodeText(plain, ctype);
          info.push('cipher    ' + humanSize(Math.round(env.ct.length * 3 / 4)) + ' · ' + ctype);
          info.push('plain     ' + humanSize(plain.length) + ' · 解密 ' + ms + 'ms');
        }
        el.previewOut.innerHTML = '<pre>' + escapeHtml(info.join('\n')) + '</pre>' +
          (body ? '<pre>' + escapeHtml(body.slice(0, 1200)) + '</pre>' : '');
      });
    }).catch(function (err) {
      el.previewOut.textContent = '失败：' + err.message;
    });
  }

  /* ---------- share management ---------- */

  function adminKey() {
    try { return localStorage.getItem('awp.adminKey') || ''; } catch (e) { return ''; }
  }

  function setAdminKey(v) {
    try { localStorage.setItem('awp.adminKey', v || ''); } catch (e) {}
  }

  function adminFetch(method, path, body) {
    var be = activeBackend();
    var key = String(el.adminKey.value || adminKey() || '').trim();
    if (!be || !key) { return Promise.reject(new Error('先填管理员密钥')); }
    setAdminKey(key);
    var opt = { method: method, headers: { 'X-Admin-Key': key } };
    if (body !== undefined) {
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    return fetch(trimBase(be.base) + path, opt).then(function (res) {
      return res.json().then(function (json) {
        if (!res.ok || !json.ok) { throw new Error((json && json.error) || ('HTTP ' + res.status)); }
        return json;
      });
    });
  }

  function shareWhen(row) {
    if (row.never) { return '无限期'; }
    try { return new Date(row.expiresAt * 1000).toLocaleString(); } catch (e) { return '-'; }
  }

  function shareIdle(row) {
    var d = row.idleDays;
    if (d == null) { return '-'; }
    if (d < 1) { return '刚刚'; }
    return Math.round(d) + ' 天前';
  }

  function renderShareRows(target, rows, mode) {
    if (!rows || !rows.length) {
      target.innerHTML = '<div class="console-meta">没有记录</div>';
      return;
    }
    target.innerHTML = '<table class="console-table"><thead><tr><th>站点</th><th>到期</th><th>最近访问</th><th>访问</th><th></th></tr></thead><tbody>' +
      rows.map(function (row) {
        var id = escapeHtml(row.id);
        var ops = '<button class="btn ghost small" data-share-open="' + id + '">打开</button> ' +
          '<button class="btn danger small" data-share-del="' + id + '">删除</button>';
        return '<tr><td class="mono">' + escapeHtml(row.host) + '</td>' +
          '<td>' + escapeHtml(shareWhen(row)) + '</td>' +
          '<td>' + escapeHtml(shareIdle(row)) + '</td>' +
          '<td>' + (row.hits || 0) + '</td>' +
          '<td>' + ops + '</td></tr>';
      }).join('') + '</tbody></table>';
    target.setAttribute('data-mode', mode);
    target.setAttribute('data-rows', JSON.stringify(rows));
  }

  function loadMyShares() {
    var be = activeBackend();
    if (!be || !be.key) { el.shareMine.innerHTML = '<div class="console-meta">先配置后端</div>'; return; }
    el.shareMine.innerHTML = '<div class="console-meta">读取中…</div>';
    apiFetch(be, 'GET', '/api/shares?uid=' + encodeURIComponent(state.uid), null).then(function (res) {
      renderShareRows(el.shareMine, res.shares || [], 'mine');
    }).catch(function (err) {
      el.shareMine.innerHTML = '<div class="console-meta">读取失败：' + escapeHtml(err.message) + '</div>';
    });
  }

  function loadAdminShares() {
    var be = activeBackend();
    if (!be) { return; }
    el.adminShares.innerHTML = '<div class="console-meta">读取中…</div>';
    adminFetch('GET', '/api/admin/shares').then(function (res) {
      renderShareRows(el.adminShares, res.shares || [], 'admin');
      el.reaperBox.classList.remove('hidden');
      loadGuestPolicy();
      if (res.reaper) {
        el.reaperEnabled.checked = res.reaper.enabled !== false;
        el.reaperIdle.value = res.reaper.idleDays;
        el.reaperRemain.value = res.reaper.minRemainingDays;
        el.reaperMeta.textContent = '自动清理：' + (res.reaper.enabled ? '开启' : '关闭') +
          ' · 闲置 ' + res.reaper.idleDays + ' 天 · 剩余至少 ' + res.reaper.minRemainingDays + ' 天 · 共 ' + (res.count || 0) + ' 条';
      }
    }).catch(function (err) {
      el.adminShares.innerHTML = '<div class="console-meta">' + escapeHtml(err.message) + '</div>';
    });
  }

  function loadGuestPolicy() {
    adminFetch('GET', '/api/admin/guest').then(function (res) {
      el.guestBox.classList.remove('hidden');
      el.guestEnabled.checked = res.enabled !== false;
      el.guestMeta.textContent = res.enabled
        ? '当前：开启。游客可以离开本站点、保存 Cookie，并在换链接时接续。'
        : '当前：关闭。游客只能看分享的站点，Cookie 只在本链接内有效。';
    }).catch(function (err) {
      el.guestMeta.textContent = '读取失败：' + err.message;
    });
  }

  function saveGuestPolicy() {
    adminFetch('PUT', '/api/admin/guest', { enabled: el.guestEnabled.checked }).then(function (res) {
      el.guestMeta.textContent = res.enabled ? '已开启游客权限' : '已关闭游客权限';
    }).catch(function (err) { el.guestMeta.textContent = '保存失败：' + err.message; });
  }

  function deleteShareRow(id, admin) {
    var be = activeBackend();
    if (!be) { return; }
    var done = admin
      ? adminFetch('DELETE', '/api/admin/shares/' + encodeURIComponent(id))
      : apiFetch(be, 'DELETE', '/api/shares/' + encodeURIComponent(id), null);
    done.then(function () {
      log('warn', '已删除分享链接 ' + id);
      loadMyShares();
      if (admin) { loadAdminShares(); }
    }).catch(function (err) { log('err', '删除分享失败: ' + err.message); });
  }

  function openShareRow(id, admin) {
    var box = admin ? el.adminShares : el.shareMine;
    var rows = JSON.parse(box.getAttribute('data-rows') || '[]');
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].id === id) {
        if (rows[i].link) { window.open(rows[i].link, '_blank', 'noopener'); }
        return;
      }
    }
  }

  function saveReaper() {
    adminFetch('PUT', '/api/admin/reaper', {
      enabled: el.reaperEnabled.checked,
      idleDays: parseInt(el.reaperIdle.value, 10) || 0,
      minRemainingDays: parseInt(el.reaperRemain.value, 10) || 0
    }).then(function (res) {
      el.reaperMeta.textContent = '已保存：' + (res.enabled ? '开启' : '关闭') +
        ' · 闲置 ' + res.idleDays + ' 天 · 剩余至少 ' + res.minRemainingDays + ' 天';
    }).catch(function (err) { el.reaperMeta.textContent = '保存失败：' + err.message; });
  }

  function runReaper() {
    adminFetch('POST', '/api/admin/reap').then(function (res) {
      el.reaperMeta.textContent = '本次清理删除 ' + res.reaped + ' 条';
      loadAdminShares();
      loadMyShares();
    }).catch(function (err) { el.reaperMeta.textContent = '清理失败：' + err.message; });
  }

  /* ---------- blank frame watchdog ---------- */

  // A sandboxed document that reloads itself (location.reload inside
  // about:srcdoc) comes back empty: the DOM is gone but the iframe keeps
  // painting white. Nothing in the page can intercept that — location is
  // unforgeable — so the shell watches the liveness ping instead and offers the
  // way out that always works: the same URL in direct mode.
  function startFrameWatch() {
    state.frameAlive = Date.now();
    state.frameWarned = false;
    if (state.frameWatchTimer) { return; }
    state.frameWatchTimer = setInterval(function () {
      if (!state.current || !state.current.upstream) { return; }
      if (state.frameWarned) { return; }
      var age = Date.now() - (state.frameAlive || 0);
      if (age < 5000) { return; }
      state.frameWarned = true;
      var upstream = state.current.upstream;
      log('warn', '页面自行 reload 后变成空白（沙箱模式的限制）: ' + upstream);
      setStatus('空白：站点自己刷新了文档（沙箱模式限制）', 'warn');
      showBlankHint(upstream);
    }, 1200);
  }

  function showBlankHint(upstream) {
    var bar = document.getElementById('blankHint');
    if (!bar) { return; }
    bar.classList.remove('hidden');
    var btn = document.getElementById('blankHintBtn');
    btn.onclick = function () {
      bar.classList.add('hidden');
      state.direct = true;
      localStorage.setItem(LS.direct, '1');
      log('ok', '改用直连模式重开: ' + upstream);
      openUrl(upstream);
    };
    var close = document.getElementById('blankHintClose');
    close.onclick = function () { bar.classList.add('hidden'); };
  }

  /* ---------- user scripts ---------- */

  var SCRIPTS_KEY = 'awp.scripts';

  function installedScripts() {
    try {
      var list = JSON.parse(localStorage.getItem(SCRIPTS_KEY) || '[]');
      return Array.isArray(list) ? list : [];
    } catch (e) { return []; }
  }

  function saveScripts(list) {
    localStorage.setItem(SCRIPTS_KEY, JSON.stringify(list));
  }

  function hostMatches(host, pattern) {
    var h = String(host || '').toLowerCase().replace(/:\d+$/, '');
    var p = String(pattern || '').toLowerCase().replace(/^\./, '');
    if (!h || !p) { return false; }
    if (p === '*') { return true; }
    return h === p || h.slice(-(p.length + 1)) === '.' + p;
  }

  function scriptsFor(host) {
    return installedScripts().filter(function (e) {
      return e && e.enabled !== false && e.source && (e.hosts || []).some(function (p) { return hostMatches(host, p); });
    });
  }

  // injectPlugins inlines the matching scripts into a document that is rendered
  // through iframe[srcdoc]. A sandboxed frame has an opaque origin, so it cannot
  // read the shell's localStorage; the shell has to paste the sources in.
  function injectPlugins(html, host) {
    var list = scriptsFor(host);
    if (!list.length) { return html; }
    var js = list.map(function (e) {
      return '/* awp-plugin:' + (e.id || e.name || '') + ' */\n' + String(e.source).replace(/<\/script/gi, '<\\/script');
    }).join('\n;\n');
    var tag = '<script data-awp-plugin="inline">\n' + js + '\n</script>';
    var lower = html.toLowerCase();
    var at = lower.indexOf('<head');
    if (at >= 0) {
      var end = lower.indexOf('>', at);
      if (end >= 0) { return html.slice(0, end + 1) + tag + html.slice(end + 1); }
    }
    return tag + html;
  }

  function installScript(entry) {
    if (!entry || !entry.source) { return false; }
    var hosts = (entry.hosts || []).filter(Boolean);
    if (!hosts.length) { return false; }
    var list = installedScripts();
    var id = entry.id || entry.url || entry.name || ('s' + Date.now());
    var existing = -1;
    for (var i = 0; i < list.length; i++) {
      if (list[i].id === id) { existing = i; break; }
    }
    var rec = {
      id: id,
      name: entry.name || id,
      hosts: hosts,
      source: entry.source,
      url: entry.url || '',
      note: entry.note || '',
      enabled: true,
      installed: Date.now()
    };
    if (existing >= 0) { rec.enabled = list[existing].enabled !== false; rec.installed = list[existing].installed || Date.now(); list[existing] = rec; }
    else { list.push(rec); }
    saveScripts(list);
    return true;
  }

  function renderScripts() {
    var list = installedScripts();
    el.scriptMeta.textContent = list.length
      ? '已安装 ' + list.length + ' 个脚本 · 生效域名 ' + list.map(function (e) { return (e.hosts || []).join('/'); }).join('，').slice(0, 100)
      : '还没有安装脚本';
    if (!list.length) {
      el.scriptInstalled.innerHTML = '<div class="console-meta">空。可以从下面的目录安装，或粘贴一个脚本链接。</div>';
      return;
    }
    el.scriptInstalled.innerHTML = '<table class="console-table"><thead><tr><th>名字</th><th>域名</th><th>状态</th><th></th></tr></thead><tbody>' +
      list.map(function (e, i) {
        return '<tr><td>' + escapeHtml(e.name || e.id) + (e.note ? '<div class="console-meta">' + escapeHtml(e.note).slice(0, 80) + '</div>' : '') + '</td>' +
          '<td class="mono">' + escapeHtml((e.hosts || []).join(', ')) + '</td>' +
          '<td>' + (e.enabled === false ? '已停用' : '启用') + '</td>' +
          '<td><button class="btn ghost small" data-script-toggle="' + i + '">' + (e.enabled === false ? '启用' : '停用') + '</button> ' +
          '<button class="btn danger small" data-script-del="' + i + '">删除</button></td></tr>';
      }).join('') + '</tbody></table>';
  }

  function toggleScript(i) {
    var list = installedScripts();
    if (!list[i]) { return; }
    list[i].enabled = list[i].enabled === false;
    saveScripts(list);
    renderScripts();
  }

  function deleteScript(i) {
    var list = installedScripts();
    if (!list[i]) { return; }
    var gone = list.splice(i, 1)[0];
    saveScripts(list);
    renderScripts();
    log('warn', '已删除脚本 ' + (gone.name || gone.id));
  }

  function installFromUrl() {
    var be = activeBackend();
    if (!be || !be.key) { setStatus('先配置一个带密钥的后端', 'err'); return; }
    var raw = String(el.scriptUrl.value || '').trim();
    if (!raw) { el.scriptMeta.textContent = '请填写脚本链接'; return; }
    el.scriptMeta.textContent = '下载中…';
    apiFetch(be, 'POST', '/api/scripts/fetch', { url: raw }).then(function (res) {
      var hosts = res.hosts || [];
      if (!hosts.length) {
        var host = cookieHostNow() || (state.current && state.current.upstream ? hostOf(state.current.upstream) : '');
        if (!host) { throw new Error('脚本没有声明 @host，请先在地址栏打开要修复的站点'); }
        hosts = [host];
        log('warn', '脚本没有 @host，按当前站点 ' + host + ' 生效');
      }
      var ok = installScript({ id: res.sha256 || raw, name: res.name || raw.split('/').pop(), hosts: hosts, source: res.source, url: raw, note: res.note });
      if (!ok) { throw new Error('脚本内容为空'); }
      el.scriptUrl.value = '';
      renderScripts();
      el.scriptMeta.textContent = '已安装 ' + (res.name || '脚本') + ' · ' + hosts.join(', ');
    }).catch(function (err) {
      el.scriptMeta.textContent = '安装失败：' + err.message;
      log('err', '脚本安装失败: ' + err.message);
    });
  }

  function loadCatalog() {
    var be = activeBackend();
    if (!be || !be.key) { el.scriptCatalog.innerHTML = '<div class="console-meta">先配置一个带密钥的后端</div>'; return; }
    el.scriptCatalog.innerHTML = '<div class="console-meta">读取中…</div>';
    apiFetch(be, 'GET', '/api/scripts', null).then(function (res) {
      var list = res.scripts || [];
      state.catalogBase = res.base || '';
      if (!list.length) { el.scriptCatalog.innerHTML = '<div class="console-meta">目录是空的</div>'; return; }
      state.catalog = list;
      el.scriptCatalog.innerHTML = '<table class="console-table"><thead><tr><th>脚本</th><th>域名</th><th></th></tr></thead><tbody>' +
        list.map(function (e, i) {
          return '<tr><td>' + escapeHtml(e.name || e.id) + (e.note ? '<div class="console-meta">' + escapeHtml(e.note) + '</div>' : '') + '</td>' +
            '<td class="mono">' + escapeHtml((e.hosts || []).join(', ')) + '</td>' +
            '<td><button class="btn ghost small" data-catalog-install="' + i + '">安装</button></td></tr>';
        }).join('') + '</tbody></table>';
    }).catch(function (err) {
      el.scriptCatalog.innerHTML = '<div class="console-meta">目录读取失败：' + escapeHtml(err.message) + '</div>';
    });
  }

  function installCatalogEntry(i) {
    var e = (state.catalog || [])[i];
    var be = activeBackend();
    if (!e || !be || !be.key) { return; }
    var base = String((state.catalogBase || '') || '');
    var file = e.file || (e.id + '.js');
    var url = /^https?:/i.test(file) ? file : base + file;
    el.scriptMeta.textContent = '下载 ' + url + ' …';
    apiFetch(be, 'POST', '/api/scripts/fetch', { url: url }).then(function (res) {
      installScript({
        id: e.id || url, name: e.name || e.id, hosts: e.hosts || res.hosts || [],
        source: res.source, url: url, note: e.note || res.note
      });
      renderScripts();
      el.scriptMeta.textContent = '已安装 ' + (e.name || e.id);
    }).catch(function (err) {
      el.scriptMeta.textContent = '安装失败：' + err.message;
    });
  }

  // Plugin messages arrive from proxied frames (they are cross-origin in
  // sandbox mode), so they are only used for the log panel.
  window.addEventListener('message', function (ev) {
    var d = ev.data;
    if (!d) { return; }
    if (d.type === 'awp-alive') { state.frameAlive = Date.now(); return; }
    if (d.type !== 'awp-plugin') { return; }
    if (d.kind === 'error') { log('err', '脚本出错 ' + d.host + ': ' + d.data); }
    else if (d.kind === 'done' && d.data && d.data.ran) { log('ok', '脚本 ' + d.data.ran + ' 个已在 ' + d.host + ' 执行'); }
  });

  function openScripts() {
    openModal('scriptModal');
    renderScripts();
    loadCatalog();
  }

  /* ---------- fingerprint ---------- */

  // fingerprintOf quantises stable browser traits — never the IP — into one hex
  // digest. It travels with every session/share request, so the server can bind
  // the proxy URL to this browser profile and to the current day.
  function fingerprintOf() {
    if (state.fpPromise) { return state.fpPromise; }
    state.fpPromise = new Promise(function (resolve) {
      var parts = [];
      var add = function (k, v) { try { parts.push(k + ':' + String(v)); } catch (e) {} };
      add('ua', navigator.userAgent);
      add('lang', navigator.languages ? navigator.languages.join(',') : navigator.language);
      add('plat', navigator.platform || '');
      add('cores', navigator.hardwareConcurrency || 0);
      add('mem', navigator.deviceMemory || 0);
      add('scr', screen.width + 'x' + screen.height + 'x' + screen.colorDepth);
      add('dpr', window.devicePixelRatio || 1);
      add('tz', new Date().getTimezoneOffset());
      add('touch', navigator.maxTouchPoints || 0);
      try {
        var c = document.createElement('canvas');
        c.width = 240; c.height = 60;
        var g = c.getContext('2d');
        g.textBaseline = 'top';
        g.font = '16px Arial';
        g.fillStyle = '#f60'; g.fillRect(0, 0, 120, 30);
        g.fillStyle = '#069'; g.fillText('AllWebProxy fingerprint', 2, 15);
        g.fillStyle = 'rgba(102,204,0,0.7)'; g.fillText('AllWebProxy fingerprint', 4, 17);
        add('canvas', c.toDataURL().slice(-240));
      } catch (e) {}
      try {
        var gl = document.createElement('canvas').getContext('webgl');
        var dbg = gl && gl.getExtension('WEBGL_debug_renderer_info');
        if (dbg) {
          add('gl', gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) + '/' + gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL));
        }
      } catch (e) {}
      resolve(AWP.hex(AWP.sha256(AWP.utf8(parts.join('|')))));
    });
    return state.fpPromise;
  }

  /* ---------- browser cookie vault ---------- */

  var VAULT_INFO = 'awp/v1/cookie-vault';

  // A share visitor has no API key, so the link secret is the vault key
  // material. The slot is per link, which is what makes the copy die with the
  // link instead of lingering in the visitor's browser.
  function vaultSecret(be) {
    if (state.share) { return String(state.share.secret || ''); }
    return String((be && be.key) || '');
  }

  function vaultSlot() {
    if (state.share) { return 'share.' + String(state.share.id || 'link'); }
    var be = activeBackend();
    return be && be.id ? be.id : '';
  }

  function vaultKeyFor(secret) {
    return AWP.hkdf(AWP.utf8(secret), AWP.utf8(VAULT_INFO), VAULT_INFO, 32);
  }

  function vaultRead(slot, secret) {
    if (!slot || !secret) { return {}; }
    try {
      var raw = localStorage.getItem('awp.cookies.' + slot);
      if (!raw) { return {}; }
      var parts = raw.split('.');
      var pt = AWP.gcmDecrypt(vaultKeyFor(secret), AWP.b64uDecode(parts[0]), AWP.b64uDecode(parts[1]), AWP.utf8(VAULT_INFO));
      return JSON.parse(AWP.fromUtf8(pt)) || {};
    } catch (e) { return {}; }
  }

  function vaultWrite(slot, secret, data) {
    if (!slot || !secret) { return; }
    try {
      var sealed = AWP.gcmEncrypt(vaultKeyFor(secret), AWP.utf8(JSON.stringify(data)), AWP.utf8(VAULT_INFO));
      localStorage.setItem('awp.cookies.' + slot,
        AWP.b64uEncode(sealed.nonce) + '.' + AWP.b64uEncode(sealed.ct));
    } catch (e) {}
  }

  function vaultLoad(be) { return vaultRead(vaultSlot(), vaultSecret(be)); }

  function vaultSave(be, vault) { vaultWrite(vaultSlot(), vaultSecret(be), vault); }

  function vaultRemember(be, host, list) {
    if (!host) { return; }
    var vault = vaultLoad(be);
    vault[host] = list;
    vaultSave(be, vault);
    hostVaultSave(host, list);
  }

  // deviceSecret keys the cross-link store: it belongs to this browser, not to
  // any single link, which is what lets a visitor keep cookies when they open a
  // different link for the same site.
  function deviceSecret() {
    try {
      var s = localStorage.getItem('awp.deviceSecret');
      if (!s) {
        s = AWP.hex(AWP.sha256(AWP.utf8(String(Date.now()) + ':' + Math.random() + ':' + navigator.userAgent)));
        localStorage.setItem('awp.deviceSecret', s);
      }
      return s;
    } catch (e) { return ''; }
  }

  function hostVaultLoad(host) {
    if (!host || !state.share || !state.share.guest) { return null; }
    var secret = deviceSecret();
    if (!secret) { return null; }
    var all = vaultRead('host', secret);
    return all[host] || null;
  }

  function hostVaultSave(host, list) {
    if (!host || !state.share || !state.share.guest) { return; }
    var secret = deviceSecret();
    if (!secret) { return; }
    var all = vaultRead('host', secret);
    all[host] = list;
    vaultWrite('host', secret, all);
  }

  // dropShareVault runs when the link stops working: the per-link copy always
  // goes, and the host copy only survives if guests are allowed to carry it.
  function dropShareVault() {
    if (!state.share) { return; }
    try { localStorage.removeItem('awp.cookies.' + vaultSlot()); } catch (e) {}
    if (state.share.guest) { return; }
    var secret = deviceSecret();
    var host = String(state.share.host || '');
    if (!secret || !host) { return; }
    var all = vaultRead('host', secret);
    if (all[host]) {
      delete all[host];
      vaultWrite('host', secret, all);
    }
  }

  // shareJson talks to the visitor facing share endpoints, which authenticate
  // with the link secret instead of the API key.
  function shareJson(method, path, body) {
    var headers = { 'X-Awp-Share': String(state.share.secret || ''), 'X-Awp-Uid': state.uid };
    var opt = { method: method, headers: headers, cache: 'no-store' };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    return fetch(path, opt).then(function (res) {
      return res.text().then(function (text) {
        var json = null;
        try { json = JSON.parse(text); } catch (e) {}
        if (res.status === 410 || res.status === 403) { dropShareVault(); }
        if (!res.ok || !json || !json.ok) {
          throw new Error((json && json.error) || ('HTTP ' + res.status));
        }
        return json;
      });
    });
  }

  function cookiesOf(hash) {
    var be = activeBackend();
    if (state.share) {
      return shareJson('GET', '/api/share/' + encodeURIComponent(state.share.token) + '/cookies');
    }
    if (!be || !be.key) { return Promise.reject(new Error('没有可用的后端密钥')); }
    return rawRequest(be, 'GET', '/api/session/' + hash + '/cookies', null).then(function (res) {
      if (!res.json || !res.json.ok) { throw new Error((res.json && res.json.error) || ('HTTP ' + res.status)); }
      return res.json;
    });
  }

  function cookiesPush(hash, host, list) {
    var be = activeBackend();
    if (state.share) {
      return shareJson('PUT', '/api/share/' + encodeURIComponent(state.share.token) + '/cookies', { cookies: list });
    }
    if (!be || !be.key) { return Promise.reject(new Error('没有可用的后端密钥')); }
    return rawRequest(be, 'PUT', '/api/session/' + hash + '/cookies',
      JSON.stringify({ host: host, cookies: list })).then(function (res) {
        if (!res.json || !res.json.ok) { throw new Error((res.json && res.json.error) || ('HTTP ' + res.status)); }
        return res.json;
      });
  }

  // pushVaultCookies seeds a brand new session with what the browser remembers
  // for that host, so a relaunch keeps the site logged in. In share mode the
  // cross-link copy (when the admin allows it) wins over the per-link one,
  // because it is the newer of the two.
  function pushVaultCookies(hash, host) {
    if (!hash || !host) { return Promise.resolve(); }
    var be = activeBackend();
    var list = null;
    if (state.share) {
      list = hostVaultLoad(host);
      var own = vaultLoad(be)[host];
      if (own && own.length) { list = own; }
    } else {
      if (!be || !be.key) { return Promise.resolve(); }
      list = vaultLoad(be)[host];
    }
    if (!list || !list.length) { return Promise.resolve(); }
    return cookiesPush(hash, host, list).catch(function () {});
  }

  /* ---------- cookie panel ---------- */

  function cookieHostNow() {
    try {
      if (state.current && state.current.upstream) { return new URL(state.current.upstream).host; }
    } catch (e) {}
    return '';
  }

  function renderCookies(data) {
    var host = cookieHostNow();
    var all = (data && data.cookies) || [];
    el.cookieMeta.textContent = '共 ' + all.length + ' 条 · 站点 ' + all.map(function (c) { return c.domain; })
      .filter(function (v, i, a) { return a.indexOf(v) === i; }).join(', ').slice(0, 120);
    if (!all.length) { el.cookieTable.innerHTML = '<div class="console-meta">这个会话还没有 Cookie</div>'; return; }
    var rows = all.map(function (c, i) {
      var expRaw = String(c.expires || '');
      var exp = (!expRaw || expRaw.indexOf('0001-01-01') === 0) ? '会话结束后失效' : new Date(expRaw).toLocaleString();
      var val = String(c.value || '');
      return '<tr><td class="mono">' + escapeHtml(c.domain) + '</td>' +
        '<td class="mono">' + escapeHtml(c.name) + '</td>' +
        '<td class="mono">' + escapeHtml(val.length > 24 ? val.slice(0, 24) + '…' : val) + '</td>' +
        '<td class="mono">' + escapeHtml(c.path || '/') + '</td>' +
        '<td class="mono">' + escapeHtml(exp) + '</td>' +
        '<td><button class="btn ghost small" data-cookie-del="' + i + '">删除</button></td></tr>';
    }).join('');
    el.cookieTable.innerHTML = '<table class="console-table"><thead><tr><th>域</th><th>名字</th><th>值</th>' +
      '<th>路径</th><th>过期</th><th></th></tr></thead><tbody>' + rows + '</tbody></table>';
    state.cookieList = all;
  }

  function refreshCookies() {
    var hash = state.session && state.session.hash;
    if (!hash && !state.share) { el.cookieMeta.textContent = '先打开一个网址'; el.cookieTable.innerHTML = ''; return; }
    el.cookieMeta.textContent = '读取中…';
    cookiesOf(hash).then(function (data) {
      renderCookies(data);
      var be = activeBackend();
      var host = cookieHostNow();
      vaultRemember(be, host, (data.cookies || []).filter(function (c) {
        return !host || c.domain === host || host.indexOf(c.domain) >= 0;
      }));
    }).catch(function (err) {
      el.cookieMeta.textContent = '读取失败：' + err.message;
    });
  }

  function openCookies() {
    openModal('cookieModal');
    refreshCookies();
  }

  // dropOneCookie rewrites the host's cookie list without one entry.
  function dropOneCookie(index) {
    var all = state.cookieList || [];
    var victim = all[index];
    if (!victim) { return; }
    var rest = all.filter(function (c, i) { return i !== index; });
    var host = victim.domain;
    var same = rest.filter(function (c) { return c.domain === host; });
    var hash = state.session && state.session.hash;
    cookiesPush(hash, host, same).then(function () {
      refreshCookies();
      log('warn', '已删除 Cookie ' + victim.name + '@' + victim.domain);
    }).catch(function (err) { el.cookieMeta.textContent = '删除失败：' + err.message; });
  }

  function clearCookiesHere() {
    var hash = state.session && state.session.hash;
    var host = cookieHostNow();
    if (!hash || !host) { el.cookieMeta.textContent = '先打开一个网址'; return; }
    var be = activeBackend();
    var clear = state.share
      ? cookiesPush(hash, host, [])
      : rawRequest(be, 'DELETE', '/api/session/' + hash + '/cookies?host=' + encodeURIComponent(host), null);
    clear
      .then(function () {
        var vault = vaultLoad(be);
        delete vault[host];
        vaultSave(be, vault);
        refreshCookies();
      }).catch(function (err) { el.cookieMeta.textContent = '清空失败：' + err.message; });
  }

  function exportCookies() {
    el.cookieIO.value = JSON.stringify(state.cookieList || [], null, 1);
    el.cookieIO.focus();
    el.cookieIO.select();
    el.cookieMeta.textContent = '已导出到下面的文本框（Ctrl+C 复制）';
  }

  function importCookies() {
    var raw = String(el.cookieIO.value || '').trim();
    if (!raw) { el.cookieMeta.textContent = '先把 JSON 粘贴到文本框'; return; }
    var list;
    try {
      list = JSON.parse(raw);
      if (!Array.isArray(list)) { list = list.cookies || []; }
    } catch (e) { el.cookieMeta.textContent = 'JSON 解析失败：' + e.message; return; }
    var hash = state.session && state.session.hash;
    if (!hash || !list.length) { el.cookieMeta.textContent = '先打开一个网址，并给出非空数组'; return; }
    var byHost = {};
    list.forEach(function (c) {
      if (!c || !c.name || !c.domain) { return; }
      (byHost[c.domain] = byHost[c.domain] || []).push(c);
    });
    var hosts = Object.keys(byHost);
    Promise.all(hosts.map(function (h) { return cookiesPush(hash, h, byHost[h]); }))
      .then(function () { refreshCookies(); el.cookieMeta.textContent = '已导入 ' + list.length + ' 条 Cookie'; })
      .catch(function (err) { el.cookieMeta.textContent = '导入失败：' + err.message; });
  }

  /* ---------- share link creation ---------- */

  function openShareModal() {
    if (state.share) { return; }
    var be = activeBackend();
    if (!be) { setStatus("先添加一个后端", "err"); return; }
    if (!be.key) { setStatus("后端「" + be.name + "」还没有密钥", "err"); return; }
    var target = (state.current && state.current.upstream) || el.urlInput.value || "";
    el.shareTarget.value = target;
    el.shareResult.classList.add("hidden");
    el.shareMeta.textContent = "";
    el.shareLink.value = "";
    el.adminKey.value = adminKey();
    loadMyShares();
    if (el.adminKey.value) { loadAdminShares(); }
    openModal("shareModal");
  }

  function createShareLink() {
    var be = activeBackend();
    if (!be || !be.key) { return; }
    var target = String(el.shareTarget.value || "").trim();
    if (!target) {
      el.shareMeta.textContent = "请填写要分享的网址";
      return;
    }
    var ttl = shareTtlSeconds();
    el.shareResult.classList.remove("hidden");
    el.shareMeta.textContent = "生成中…";
    el.shareLink.value = "";
    var body = { uid: state.uid, url: target, ttl: ttl };
    if (el.shareCookies && el.shareCookies.checked) {
      body.source = state.session && state.session.hash;
      body.carryCookies = true;
    }
    apiFetch(be, "POST", "/api/share", body).then(function (res) {
      state.shareLast = { token: res.token, link: res.link };
      el.shareLink.value = res.link;
      loadMyShares();
      var when = res.never ? "永不过期" : "有效期至 " + shareExpiryText(res.expiresAt);
      el.shareMeta.textContent = when + " · 可访问 " + res.host + " 及其子域" +
        (res.cookies ? " · 已附带登录状态" : "");
      log("ok", "分享链接 " + res.link);
    }).catch(function (err) {
      el.shareMeta.textContent = "失败: " + err.message;
      log("err", "创建分享链接失败: " + err.message);
    });
  }

  function copyShareLink() {
    var text = el.shareLink.value;
    if (!text) { return; }
    var fallback = function () {
      el.shareLink.focus();
      el.shareLink.select();
      el.shareMeta.textContent = "已选中，请按 Ctrl+C 复制";
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        el.shareMeta.textContent = "已复制到剪贴板";
      }, fallback);
      return;
    }
    fallback();
  }

  function revokeShareLink() {
    var be = activeBackend();
    var last = state.shareLast;
    if (!be || !last || !last.token) { return; }
    apiFetch(be, "DELETE", "/api/share/" + last.token, null).then(function () {
      state.shareLast = null;
      el.shareLink.value = "";
      el.shareMeta.textContent = "已撤销，链接立即失效";
      log("warn", "分享链接已撤销");
    }).catch(function (err) {
      el.shareMeta.textContent = "撤销失败: " + err.message;
    });
  }

  /* ---------- wiring ---------- */

  function bind() {
    el.goBtn.onclick = function () { goFromInput(); };
    el.urlInput.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { ev.preventDefault(); goFromInput(); }
    });

    el.backendSelect.onchange = function () {
      state.activeId = el.backendSelect.value;
      localStorage.setItem(LS.active, state.activeId);
      renderBackends();
      fetchInfo(activeBackend());
      showWelcomeIfNeeded();
    };

    el.frame.onload = function () { onFrameLoad(); };

    el.brandHome.onclick = function () { showWelcome(''); };
    el.manageBtn.onclick = function () { renderBackends(); openModal('manageModal'); };
    el.settingsBtn.onclick = function () { openSettings(); };
    el.logBtn.onclick = function () { el.logPanel.classList.toggle('hidden'); };
    el.closeLogBtn.onclick = function () { el.logPanel.classList.add('hidden'); };
    el.clearLogBtn.onclick = function () { state.logs = []; el.logBody.innerHTML = ''; };

    // The hero field is a mirror of #urlInput: typing keeps both in sync so the
    // console, history and "current url" logic keep reading one source of truth.
    el.heroForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      el.urlInput.value = el.heroInput.value.trim();
      goFromInput();
    });
    el.heroInput.addEventListener('input', function () {
      el.urlInput.value = el.heroInput.value;
    });
    el.heroManageBtn.onclick = function () { renderBackends(); openModal('manageModal'); };
    el.heroConsoleBtn.onclick = function () { openConsole(); };
    el.consoleBtn.onclick = function () { openConsole(); };
    el.cookieBtn.onclick = function () { openCookies(); };
    el.scriptsBtn.onclick = function () { openScripts(); };
    if (el.shareHudCookie) { el.shareHudCookie.onclick = function () { openCookies(); }; }
    el.scriptAddBtn.onclick = function () { installFromUrl(); };
    el.scriptCatalogBtn.onclick = function () { loadCatalog(); };
    el.shareRefreshBtn.onclick = function () { loadMyShares(); };
    el.adminLoadBtn.onclick = function () { loadAdminShares(); };
    el.reaperSaveBtn.onclick = function () { saveReaper(); };
    el.reaperRunBtn.onclick = function () { runReaper(); };
    el.guestEnabled.onchange = function () { saveGuestPolicy(); };
    [el.shareMine, el.adminShares].forEach(function (box) {
      box.addEventListener('click', function (ev) {
        var t = ev.target;
        if (!t || !t.closest) { return; }
        var del = t.closest('[data-share-del]');
        if (del) { deleteShareRow(del.getAttribute('data-share-del'), box === el.adminShares); return; }
        var open = t.closest('[data-share-open]');
        if (open) { openShareRow(open.getAttribute('data-share-open'), box === el.adminShares); }
      });
    });
    el.shareTtl.onchange = function () {
      var custom = el.shareTtl.value === "custom";
      el.shareCustom.classList.toggle("hidden", !custom);
      if (custom) { el.shareCustomValue.focus(); }
    };
    el.scriptInstalled.addEventListener('click', function (ev) {
      var t = ev.target;
      if (!t || !t.closest) { return; }
      var tg = t.closest('[data-script-toggle]');
      if (tg) { toggleScript(parseInt(tg.getAttribute('data-script-toggle'), 10)); return; }
      var dl = t.closest('[data-script-del]');
      if (dl) { deleteScript(parseInt(dl.getAttribute('data-script-del'), 10)); }
    });
    el.scriptCatalog.addEventListener('click', function (ev) {
      var t = ev.target;
      if (!t || !t.closest) { return; }
      var b = t.closest('[data-catalog-install]');
      if (b) { installCatalogEntry(parseInt(b.getAttribute('data-catalog-install'), 10)); }
    });
    el.cookieRefreshBtn.onclick = function () { refreshCookies(); };
    el.cookieExportBtn.onclick = function () { exportCookies(); };
    el.cookieImportBtn.onclick = function () { importCookies(); };
    el.cookieClearBtn.onclick = function () { clearCookiesHere(); };
    el.cookieTable.addEventListener('click', function (ev) {
      var btn = ev.target && ev.target.closest ? ev.target.closest('[data-cookie-del]') : null;
      if (!btn) { return; }
      dropOneCookie(parseInt(btn.getAttribute('data-cookie-del'), 10));
    });
    // The vault is the browser's own copy: restore it when the server jar is
    // empty after a backend change or a restart.
    el.cookiePullVaultBtn.onclick = function () {
      var be = activeBackend();
      var host = cookieHostNow();
      var hash = state.session && state.session.hash;
      if (!be || !host || !hash) { el.cookieMeta.textContent = '先打开一个网址'; return; }
      var list = vaultLoad(be)[host];
      if (!list || !list.length) { el.cookieMeta.textContent = '浏览器副本里没有这个站点的 Cookie'; return; }
      cookiesPush(hash, host, list).then(function () {
        refreshCookies();
        el.cookieMeta.textContent = '已从浏览器副本恢复 ' + list.length + ' 条';
      }).catch(function (err) { el.cookieMeta.textContent = '恢复失败：' + err.message; });
    };
    el.shareBtn.onclick = function () { openShareModal(); };
    el.shareCreateBtn.onclick = function () { createShareLink(); };
    el.shareCopyBtn.onclick = function () { copyShareLink(); };
    el.shareRevokeBtn.onclick = function () { revokeShareLink(); };
    el.shareOpenBtn.onclick = function () {
      if (el.shareLink.value) { window.open(el.shareLink.value, '_blank', 'noopener'); }
    };
    el.heroCryptoBtn.onclick = function () {
      if (el.cryptoSection) { el.cryptoSection.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
    };

    el.reqSendBtn.onclick = function () {
      sendConsole(el.reqMethod.value, el.reqPath.value.trim() || '/api/info', el.reqBody.value.trim());
    };
    el.previewBtn.onclick = function () { runPreview(); };
    Array.prototype.forEach.call(document.querySelectorAll('[data-preset]'), function (btn) {
      btn.onclick = function () {
        var which = btn.getAttribute('data-preset');
        if (which === 'session') { presetSession(); return; }
        var map = {
          health: ['GET', '/api/health', ''],
          info: ['GET', '/api/info', ''],
          sessions: ['GET', '/api/sessions', ''],
          verify: ['POST', '/api/verify', '']
        };
        var hit = map[which];
        if (!hit) { return; }
        el.reqMethod.value = hit[0];
        el.reqPath.value = hit[1];
        el.reqBody.value = hit[2];
        sendConsole(hit[0], hit[1], hit[2]);
      };
    });

    Array.prototype.forEach.call(document.querySelectorAll('[data-close]'), function (btn) {
      btn.onclick = function () { closeModal(btn.getAttribute('data-close')); };
    });

    el.addBackendForm.onsubmit = function (ev) {
      ev.preventDefault();
      var f = ev.target;
      var name = f.name.value.trim() || 'backend';
      var base = trimBase(f.base.value.trim());
      var key = f.key.value.trim();
      if (!base) { return; }
      if (!/^https?:\/\//i.test(base)) { base = 'https://' + base; }
      state.backends.push({ id: randomId(), name: name, base: base, key: key });
      state.activeId = state.backends[state.backends.length - 1].id;
      localStorage.setItem(LS.active, state.activeId);
      saveBackends();
      f.reset();
      renderBackends();
      showWelcomeIfNeeded();
    };

    el.useThisOriginBtn.onclick = function () {
      var f = el.addBackendForm;
      f.base.value = location.origin;
      if (!f.name.value) { f.name.value = location.host || '本机'; }
    };

    el.saveSettingsBtn.onclick = function () {
      var uid = el.uidInput.value.trim();
      if (uid) {
        state.uid = uid;
        localStorage.setItem(LS.uid, uid);
      }
      state.trusted = el.trustedToggle.checked;
      localStorage.setItem(LS.trusted, state.trusted ? '1' : '0');
      state.direct = el.directToggle.checked;
      localStorage.setItem(LS.direct, state.direct ? '1' : '0');
      state.proxyAll = el.proxyAllToggle.checked;
      localStorage.setItem(LS.proxyAll, state.proxyAll ? '1' : '0');
      state.verbose = el.verboseToggle.checked;
      localStorage.setItem(LS.verbose, state.verbose ? '1' : '0');
      applySandbox();
      setBadges(state.session && state.session.hash,
        state.directActive ? '直连模式' : (state.trusted ? '同源模式' : '沙箱模式'));
      closeModal('settingsModal');
      log('debug', '设置已保存 uid=' + state.uid + ' trusted=' + state.trusted);
      // boot.js reads awp.proxyall when the document parses, so an already
      // loaded page needs one more navigation to pick the new value up.
      if (state.directActive && state.current && state.current.proxyUrl) {
        loadDirect(state.current.proxyUrl, { push: false });
      }
    };

    el.backBtn.onclick = function () {
      if (state.hIndex <= 0) { return; }
      state.hIndex--;
      var h = state.history[state.hIndex];
      state.session = { hash: h.hash };
      loadProxyUrl(h.proxyUrl, { push: false }).catch(function (err) {
        setStatus('失败: ' + err.message, 'err');
      });
      updateNavButtons();
    };

    el.fwdBtn.onclick = function () {
      if (state.hIndex >= state.history.length - 1) { return; }
      state.hIndex++;
      var h = state.history[state.hIndex];
      state.session = { hash: h.hash };
      loadProxyUrl(h.proxyUrl, { push: false }).catch(function (err) {
        setStatus('失败: ' + err.message, 'err');
      });
      updateNavButtons();
    };

    // Heavy pages (video players especially) are far happier in a whole tab of
    // their own: no shared main thread with this shell, no iframe sandbox.
    el.newTabBtn.onclick = function () {
      var cur = state.current;
      if (cur && cur.proxyUrl) {
        // A real anchor click opens a tab (window.open tends to become a popup
        // window, which some browsers block outright).
        var a = document.createElement('a');
        a.href = cur.proxyUrl;
        a.target = '_blank';
        a.rel = 'noopener';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
      } else {
        setStatus('先打开一个网址，再用新标签查看', 'warn');
      }
    };

    el.reloadBtn.onclick = function () {
      var cur = state.current;
      if (cur && cur.proxyUrl) {
        loadProxyUrl(cur.proxyUrl, { push: false }).catch(function (err) {
          setStatus('失败: ' + err.message, 'err');
        });
      } else {
        goFromInput();
      }
    };

    window.addEventListener('message', onMessage);
  }

  function goFromInput() {
    var v = el.urlInput.value.trim();
    if (!v) { return; }
    openUrl(v).catch(function () {});
  }

  function openSettings() {
    el.uidInput.value = state.uid;
    el.trustedToggle.checked = state.trusted;
    el.directToggle.checked = state.direct;
    el.proxyAllToggle.checked = state.proxyAll;
    el.verboseToggle.checked = state.verbose;
    openModal('settingsModal');
  }

  function boot() {
    grab();
    state.sharePending = !!(window.__AWP_SHARE__ && window.__AWP_SHARE__.share);
    loadState();
    applySandbox();
    bind();
    renderBackends();
    fetchInfo(activeBackend());
    // Warm the direct-mode worker up while the visitor is still typing: by the
    // time the first proxy URL loads, it already controls the origin.
    ensureServiceWorker(activeBackend());
    updateNavButtons();
    setBadges('', state.trusted ? '同源模式' : '沙箱模式');
    showWelcomeIfNeeded();
    log('debug', 'frontend ready, uid=' + state.uid + ', backends=' + state.backends.length);

    // A frontend-only shell reached through ?base= has no key yet: ask once so the
    // operator does not have to dig into the backend manager first.
    var bootBe = activeBackend();
    if (paramBase() && bootBe && !bootBe.key && !state.share) {
      var typed = window.prompt('输入后端 ' + bootBe.name + ' 的密钥', '');
      if (typed !== null) {
        bootBe.key = typed.trim();
        saveBackends();
        renderBackends();
        fetchInfo(bootBe);
      }
    }

    if (state.sharePending) {
      enterShare(window.__AWP_SHARE__).catch(function (err) {
        setStatus('分享链接加载失败: ' + err.message, 'err');
        log('err', err.message);
      });
    }

    apiFetch(activeBackend(), 'GET', '/api/info').then(function (info) {
      el.verLabel.textContent = 'v' + info.version;
      if (info.envelopeVersion !== 1) {
        log('warn', '后端信封版本为 ' + info.envelopeVersion + '，前端只支持 1');
      }
    }).catch(function () {});

    if (location.hash && location.hash.indexOf('#u=') === 0) {
      var target = decodeURIComponent(location.hash.slice(3));
      if (target) { openUrl(target).catch(function () {}); }
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot, { once: true });
  } else {
    boot();
  }
})();
