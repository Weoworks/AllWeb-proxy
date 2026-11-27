/*
 * web/crypto.js - byte-for-byte twin of internal/secure/crypto.go.
 *
 * Pure JavaScript, no WebCrypto: crypto.subtle only exists in secure contexts,
 * and this proxy is routinely served over plain HTTP on a LAN.
 *
 * Primitives: SHA-256, HMAC-SHA256, HKDF-SHA256, AES-256-GCM (decrypt + encrypt).
 * Everything works on Uint8Array and on the unpadded base64url wire format.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) { module.exports = api; }
  if (root) { root.AWP = api; }
})(typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : this), function () {
  'use strict';

  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }

  function sha256(msg) {
    var len = msg.length;
    var blocks = ((len + 9 + 63) >> 6) << 6;
    var buf = new Uint8Array(blocks);
    buf.set(msg);
    buf[len] = 0x80;
    var dv = new DataView(buf.buffer);
    var bits = len * 8;
    dv.setUint32(blocks - 8, Math.floor(bits / 4294967296));
    dv.setUint32(blocks - 4, bits >>> 0);

    var H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    var w = new Uint32Array(64);
    for (var off = 0; off < blocks; off += 64) {
      for (var i = 0; i < 16; i++) { w[i] = dv.getUint32(off + i * 4); }
      for (i = 16; i < 64; i++) {
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var out = new Uint8Array(32);
    var odv = new DataView(out.buffer);
    for (i = 0; i < 8; i++) { odv.setUint32(i * 4, H[i]); }
    return out;
  }

  function hmac(key, msg) {
    if (typeof key === 'string') { key = utf8(key); }
    if (key.length > 64) { key = sha256(key); }
    var ipad = new Uint8Array(64 + msg.length);
    var opad = new Uint8Array(64 + 32);
    for (var i = 0; i < 64; i++) {
      var k = i < key.length ? key[i] : 0;
      ipad[i] = k ^ 0x36;
      opad[i] = k ^ 0x5c;
    }
    ipad.set(msg, 64);
    opad.set(sha256(ipad), 64);
    return sha256(opad);
  }

  function hkdf(ikm, salt, info, length) {
    if (typeof ikm === 'string') { ikm = utf8(ikm); }
    if (typeof salt === 'string') { salt = utf8(salt); }
    if (typeof info === 'string') { info = utf8(info); }
    if (!salt || salt.length === 0) { salt = new Uint8Array(32); }
    var prk = hmac(salt, ikm);
    var out = new Uint8Array(length);
    var t = new Uint8Array(0);
    var pos = 0, counter = 1;
    while (pos < length) {
      var msg = concat(t, info, new Uint8Array([counter]));
      t = hmac(prk, msg);
      var n = Math.min(t.length, length - pos);
      out.set(t.subarray(0, n), pos);
      pos += n;
      counter++;
      if (counter > 255) { break; }
    }
    return out;
  }

  function deriveEnvelopeKey(apiKey, sessionHash) {
    return hkdf(utf8(apiKey), utf8(sessionHash), 'awp/v1/envelope', 32);
  }

  function aadString(version, hash, kind, status, ts) {
    return 'awp/v' + version + '|' + hash + '|' + kind + '|' + status + '|' + ts;
  }

  function sessionHash(secret, uid, targetURL, nonce) {
    var msg = concat(utf8('awp/v1/hash'), new Uint8Array([0]), utf8(uid), new Uint8Array([0]),
      utf8(targetURL), new Uint8Array([0]), utf8(nonce));
    return b64uEncode(hmac(utf8(secret), msg).subarray(0, 16));
  }

  /* ---------- AES-256 ---------- */

  var SBOX = null, INV_SBOX = null;

  function initTables() {
    if (SBOX) { return; }
    var sbox = new Uint8Array(256);
    var inv = new Uint8Array(256);
    function mul(a, b) {
      var p = 0;
      for (var i = 0; i < 8; i++) {
        if (b & 1) { p ^= a; }
        var hi = a & 0x80;
        a = (a << 1) & 0xff;
        if (hi) { a ^= 0x1b; }
        b >>= 1;
      }
      return p;
    }
    for (var i = 1; i < 256; i++) {
      for (var j = 1; j < 256; j++) {
        if (mul(i, j) === 1) { inv[i] = j; break; }
      }
    }
    function rotl8(x, k) { return ((x << k) | (x >>> (8 - k))) & 0xff; }
    for (i = 0; i < 256; i++) {
      var x = inv[i];
      sbox[i] = (x ^ rotl8(x, 1) ^ rotl8(x, 2) ^ rotl8(x, 3) ^ rotl8(x, 4) ^ 0x63) & 0xff;
    }
    for (i = 0; i < 256; i++) { inv[sbox[i]] = i; }
    SBOX = sbox;
    INV_SBOX = inv;
  }

  function xtime(a) { return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff; }

  function expandKey256(key) {
    initTables();
    if (key.length !== 32) { throw new Error('AES-256 needs a 32 byte key'); }
    var w = new Uint8Array(240);
    w.set(key);
    var rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    var rc = 0;
    for (var i = 32; i < 240; i += 4) {
      var t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
      if (i % 32 === 0) {
        var tmp = t0;
        t0 = SBOX[t1] ^ rcon[rc++];
        t1 = SBOX[t2];
        t2 = SBOX[t3];
        t3 = SBOX[tmp];
      } else if (i % 32 === 16) {
        t0 = SBOX[t0]; t1 = SBOX[t1]; t2 = SBOX[t2]; t3 = SBOX[t3];
      }
      w[i] = w[i - 32] ^ t0;
      w[i + 1] = w[i - 31] ^ t1;
      w[i + 2] = w[i - 30] ^ t2;
      w[i + 3] = w[i - 29] ^ t3;
    }
    return w;
  }

  function encryptBlock(rk, input) {
    var s = new Uint8Array(16);
    var i;
    for (i = 0; i < 16; i++) { s[i] = input[i] ^ rk[i]; }
    for (var round = 1; round <= 14; round++) {
      var t = new Uint8Array(16);
      for (var c = 0; c < 4; c++) {
        for (var r = 0; r < 4; r++) {
          t[c * 4 + r] = SBOX[s[(((c + r) & 3) * 4) + r]];
        }
      }
      if (round !== 14) {
        for (c = 0; c < 4; c++) {
          var a0 = t[c * 4], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
          var x0 = xtime(a0), x1 = xtime(a1), x2 = xtime(a2), x3 = xtime(a3);
          t[c * 4] = x0 ^ (x1 ^ a1) ^ a2 ^ a3;
          t[c * 4 + 1] = a0 ^ x1 ^ (x2 ^ a2) ^ a3;
          t[c * 4 + 2] = a0 ^ a1 ^ x2 ^ (x3 ^ a3);
          t[c * 4 + 3] = (x0 ^ a0) ^ a1 ^ a2 ^ x3;
        }
      }
      var base = round * 16;
      for (i = 0; i < 16; i++) { s[i] = t[i] ^ rk[base + i]; }
    }
    return s;
  }

  /* ---------- GCM ---------- */

  function ghashMul(H, X) {
    var Z0 = 0, Z1 = 0, Z2 = 0, Z3 = 0;
    var V0 = H[0], V1 = H[1], V2 = H[2], V3 = H[3];
    for (var i = 0; i < 128; i++) {
      if ((X[i >> 5] >>> (31 - (i & 31))) & 1) {
        Z0 ^= V0; Z1 ^= V1; Z2 ^= V2; Z3 ^= V3;
      }
      var lsb = V3 & 1;
      V3 = ((V3 >>> 1) | ((V2 & 1) << 31)) >>> 0;
      V2 = ((V2 >>> 1) | ((V1 & 1) << 31)) >>> 0;
      V1 = ((V1 >>> 1) | ((V0 & 1) << 31)) >>> 0;
      V0 = ((V0 >>> 1) ^ (lsb ? 0xe1000000 : 0)) >>> 0;
    }
    return [Z0 >>> 0, Z1 >>> 0, Z2 >>> 0, Z3 >>> 0];
  }

  function ghash(H, aad, ct) {
    var Y = [0, 0, 0, 0];
    function feed(bytes) {
      var n = ((bytes.length + 15) >> 4) << 4;
      if (n === 0) { return; }
      var buf = new Uint8Array(n);
      buf.set(bytes);
      var dv = new DataView(buf.buffer);
      for (var off = 0; off < n; off += 16) {
        var X = [
          dv.getUint32(off) ^ Y[0],
          dv.getUint32(off + 4) ^ Y[1],
          dv.getUint32(off + 8) ^ Y[2],
          dv.getUint32(off + 12) ^ Y[3]
        ];
        Y = ghashMul(H, X);
      }
    }
    feed(aad);
    feed(ct);
    var lb = new Uint8Array(16);
    var ldv = new DataView(lb.buffer);
    ldv.setUint32(0, Math.floor(aad.length / 536870912));
    ldv.setUint32(4, (aad.length * 8) >>> 0);
    ldv.setUint32(8, Math.floor(ct.length / 536870912));
    ldv.setUint32(12, (ct.length * 8) >>> 0);
    feed(lb);
    return Y;
  }

  function gcmSetup(key, nonce) {
    if (nonce.length !== 12) { throw new Error('GCM nonce must be 12 bytes'); }
    var rk = expandKey256(key);
    var H = encryptBlock(rk, new Uint8Array(16));
    var Hw = [0, 0, 0, 0];
    var hdv = new DataView(H.buffer);
    Hw[0] = hdv.getUint32(0); Hw[1] = hdv.getUint32(4); Hw[2] = hdv.getUint32(8); Hw[3] = hdv.getUint32(12);
    var J0 = new Uint8Array(16);
    J0.set(nonce);
    J0[15] = 1;
    return { rk: rk, Hw: Hw, J0: J0 };
  }

  function ctrXor(rk, J0, data) {
    var out = new Uint8Array(data.length);
    var ctr = new Uint8Array(16);
    ctr.set(J0);
    for (var off = 0; off < data.length; off += 16) {
      // increment the low 32 bits of the counter
      var c = ((ctr[12] << 24) | (ctr[13] << 16) | (ctr[14] << 8) | ctr[15]) >>> 0;
      c = (c + 1) >>> 0;
      ctr[12] = (c >>> 24) & 0xff; ctr[13] = (c >>> 16) & 0xff; ctr[14] = (c >>> 8) & 0xff; ctr[15] = c & 0xff;
      var ks = encryptBlock(rk, ctr);
      var n = Math.min(16, data.length - off);
      for (var i = 0; i < n; i++) { out[off + i] = data[off + i] ^ ks[i]; }
    }
    return out;
  }

  function gcmTag(ctx, aad, ct) {
    var S = ghash(ctx.Hw, aad, ct);
    var ej0 = encryptBlock(ctx.rk, ctx.J0);
    var dv = new DataView(ej0.buffer);
    var tag = new Uint8Array(16);
    var tdv = new DataView(tag.buffer);
    tdv.setUint32(0, (S[0] ^ dv.getUint32(0)) >>> 0);
    tdv.setUint32(4, (S[1] ^ dv.getUint32(4)) >>> 0);
    tdv.setUint32(8, (S[2] ^ dv.getUint32(8)) >>> 0);
    tdv.setUint32(12, (S[3] ^ dv.getUint32(12)) >>> 0);
    return tag;
  }

  function gcmEncrypt(key, plaintext, aad, nonce) {
    if (typeof aad === 'string') { aad = utf8(aad); }
    aad = aad || new Uint8Array(0);
    if (!nonce) {
      nonce = new Uint8Array(12);
      if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
        crypto.getRandomValues(nonce);
      } else {
        for (var i = 0; i < 12; i++) { nonce[i] = Math.floor(Math.random() * 256); }
      }
    }
    var ctx = gcmSetup(key, nonce);
    var ct = ctrXor(ctx.rk, ctx.J0, plaintext);
    var tag = gcmTag(ctx, aad, ct);
    return { nonce: nonce, ct: concat(ct, tag) };
  }

  function gcmDecrypt(key, nonce, data, aad) {
    if (typeof aad === 'string') { aad = utf8(aad); }
    aad = aad || new Uint8Array(0);
    if (data.length < 16) { throw new Error('ciphertext too short'); }
    var ctx = gcmSetup(key, nonce);
    var ct = data.subarray(0, data.length - 16);
    var tag = data.subarray(data.length - 16);
    var expect = gcmTag(ctx, aad, ct);
    var diff = 0;
    for (var i = 0; i < 16; i++) { diff |= expect[i] ^ tag[i]; }
    if (diff !== 0) { throw new Error('authentication failed (wrong key or tampered payload)'); }
    return ctrXor(ctx.rk, ctx.J0, ct);
  }

  /* ---------- helpers ---------- */

  function concat() {
    var total = 0, i;
    for (i = 0; i < arguments.length; i++) { total += arguments[i].length; }
    var out = new Uint8Array(total);
    var pos = 0;
    for (i = 0; i < arguments.length; i++) { out.set(arguments[i], pos); pos += arguments[i].length; }
    return out;
  }

  var encoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
  var decoder = typeof TextDecoder !== 'undefined' ? new TextDecoder() : null;

  function utf8(s) {
    if (encoder) { return encoder.encode(String(s)); }
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) { out.push(c); }
      else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
      else { out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
    }
    return new Uint8Array(out);
  }

  function fromUtf8(bytes) {
    if (decoder) { return decoder.decode(bytes); }
    var s = '';
    for (var i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
    return s;
  }

  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  var B64IDX = {};
  for (var bi = 0; bi < B64.length; bi++) { B64IDX[B64[bi]] = bi; }
  B64IDX['+'] = 62; B64IDX['/'] = 63;

  function b64uEncode(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i += 3) {
      var b0 = bytes[i];
      var b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      var b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      out += B64[b0 >> 2];
      out += B64[((b0 & 3) << 4) | (b1 >> 4)];
      if (i + 1 < bytes.length) { out += B64[((b1 & 15) << 2) | (b2 >> 6)]; }
      if (i + 2 < bytes.length) { out += B64[b2 & 63]; }
    }
    return out;
  }

  function b64uDecode(str) {
    str = String(str).replace(/=+$/, '');
    var out = [];
    var acc = 0, bits = 0;
    for (var i = 0; i < str.length; i++) {
      var v = B64IDX[str[i]];
      if (v === undefined) { throw new Error('invalid base64url character: ' + str[i]); }
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((acc >> bits) & 0xff);
      }
    }
    return new Uint8Array(out);
  }

  function hex(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) { s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16); }
    return s;
  }

  return {
    sha256: sha256,
    hmac: hmac,
    hkdf: hkdf,
    deriveEnvelopeKey: deriveEnvelopeKey,
    aadString: aadString,
    sessionHash: sessionHash,
    gcmEncrypt: gcmEncrypt,
    gcmDecrypt: gcmDecrypt,
    b64uEncode: b64uEncode,
    b64uDecode: b64uDecode,
    utf8: utf8,
    fromUtf8: fromUtf8,
    concat: concat,
    hex: hex
  };
});
