// @name  沙箱重写后再补垫片 / re-arm the shim after a document rewrite
// @host  *
// @note  站点用 document.open()/document.write() 重写自己时，先前注入的脚本会一起消失；这里钩住重写，重写结束后把垫片补回去。
(function () {
  if (window.__awpKeepShim) { return; }
  window.__awpKeepShim = true;

  var rearm = function () {
    try {
      if (window.__awpStorageShim) { return; }
      var el = document.createElement('script');
      el.textContent = '(' + String(window.__awpShimSource || '') + ')();';
      if (window.__awpShimSource) { document.documentElement.appendChild(el); }
    } catch (e) {}
  };

  try {
    var open = document.open, write = document.write, close = document.close;
    document.open = function () {
      var r = open.apply(document, arguments);
      setTimeout(rearm, 0);
      return r;
    };
    document.write = function () {
      var r = write.apply(document, arguments);
      setTimeout(rearm, 0);
      return r;
    };
    document.close = function () {
      var r = close.apply(document, arguments);
      setTimeout(rearm, 0);
      return r;
    };
  } catch (e) {}
})();
