// @name  沙箱模式存储垫片 / sandbox storage shim
// @host  *
// @note  加密（沙箱）模式下页面是不透明源，localStorage / document.cookie 会抛 SecurityError，很多站点因此在解析阶段就白屏。这个脚本用内存实现把它们补上。
(function () {
  if (window.__awpStorageShim) { return; }
  window.__awpStorageShim = true;

  function works(fn) {
    try { fn(); return true; } catch (e) { return false; }
  }

  function memory() {
    var data = {};
    var api = {
      getItem: function (k) {
        k = String(k);
        return Object.prototype.hasOwnProperty.call(data, k) ? data[k] : null;
      },
      setItem: function (k, v) { data[String(k)] = String(v); },
      removeItem: function (k) { delete data[String(k)]; },
      clear: function () { data = {}; },
      key: function (i) {
        var ks = Object.keys(data);
        return i >= 0 && i < ks.length ? ks[i] : null;
      }
    };
    Object.defineProperty(api, 'length', { get: function () { return Object.keys(data).length; } });
    return api;
  }

  function define(name, value) {
    try {
      Object.defineProperty(window, name, { configurable: true, get: function () { return value; } });
    } catch (e) {
      try { window[name] = value; } catch (e2) {}
    }
  }

  if (!works(function () { return window.localStorage.getItem('__awp'); })) {
    define('localStorage', memory());
  }
  if (!works(function () { return window.sessionStorage.getItem('__awp'); })) {
    define('sessionStorage', memory());
  }

  if (!works(function () { return document.cookie; })) {
    var jar = {};
    try {
      Object.defineProperty(document, 'cookie', {
        configurable: true,
        get: function () {
          return Object.keys(jar).map(function (k) { return k + '=' + jar[k]; }).join('; ');
        },
        set: function (raw) {
          var parts = String(raw).split(';');
          var pair = parts.shift() || '';
          var i = pair.indexOf('=');
          if (i < 0) { return; }
          var name = pair.slice(0, i).trim();
          var value = pair.slice(i + 1).trim();
          var gone = /max-age\s*=\s*0|expires\s*=\s*thu, 01 jan 1970/i.test(parts.join(';'));
          if (gone) { delete jar[name]; } else { jar[name] = value; }
        }
      });
    } catch (e) {}
  }

  // indexedDB exists in a sandboxed frame but open() throws synchronously, which
  // escapes most sites' promise chains. Turn the throw into an async error.
  try {
    if (window.indexedDB && typeof window.indexedDB.open === 'function') {
      var realOpen = window.indexedDB.open.bind(window.indexedDB);
      window.indexedDB.open = function () {
        var args = arguments;
        var fake = { onsuccess: null, onerror: null, onupgradeneeded: null, onblocked: null, result: null, error: null };
        try {
          return realOpen.apply(null, args);
        } catch (e) {
          setTimeout(function () {
            fake.error = e;
            if (typeof fake.onerror === 'function') { fake.onerror({ target: fake }); }
          }, 0);
          return fake;
        }
      };
    }
  } catch (e) {}
})();
