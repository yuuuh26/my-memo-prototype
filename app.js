/* My Memo 空アプリ試験 Prototype v0.1.0 — メイン診断スクリプト
 * 外部通信ゼロ・架空データのみ。
 * PRF出力・鍵・資格情報IDの生値・Argon2idハッシュ値は画面にもコンソールにも出力しない。
 */

'use strict';

(() => {
  const APP_VERSION = '0.1.0';
  const DB_NAME = 'my-memo-proto-db';
  const DB_VERSION = 1;
  const STORE_DIAG = 'diag_records';
  const STORE_WEBAUTHN = 'webauthn_test';
  const STORE_PLAINTEXT = 'plaintext_check';

  // 架空の固定試験定数（秘密情報ではない）
  const DUMMY_USER_HANDLE = new Uint8Array([
    0x4d, 0x4d, 0x50, 0x52, 0x4f, 0x54, 0x4f, 0x55,
    0x53, 0x45, 0x52, 0x30, 0x30, 0x30, 0x30, 0x31,
    0x4d, 0x4d, 0x50, 0x52, 0x4f, 0x54, 0x4f, 0x55,
    0x53, 0x45, 0x52, 0x30, 0x30, 0x30, 0x30, 0x31
  ]);

  const FIXED_PRF_INPUT = new Uint8Array([
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
  ]);

  const ALT_PRF_INPUT = new Uint8Array([
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
    0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf
  ]);

  const P10_DUMMY_MARKER = 'MYMEMO-DUMMY-MARKER-PLAINTEXT-CHECK-2026';

  const ARGON2_PARAMS = {
    memorySize: 65536,
    iterations: 3,
    parallelism: 1,
    hashLength: 32,
    consecutiveRuns: 5
  };

  let deferredInstallPrompt = null;
  let swRegistration = null;
  let argon2Worker = null;
  let argon2Running = false;
  let webAuthnBusy = false;

  // ========== DOM ヘルパー（textContent のみ使用） ==========
  function $(id) {
    return document.getElementById(id);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function setBadge(el, kind, text) {
    el.className = 'badge badge-' + kind;
    el.textContent = text;
  }

  function renderKv(container, rows) {
    clearEl(container);
    for (const [k, v, mono] of rows) {
      const kEl = document.createElement('div');
      kEl.className = 'kv-key';
      kEl.textContent = k;
      const vEl = document.createElement('div');
      vEl.className = mono ? 'kv-val mono' : 'kv-val';
      vEl.textContent = v;
      container.appendChild(kEl);
      container.appendChild(vEl);
    }
  }

  function formatBytes(bytes) {
    if (typeof bytes !== 'number' || !Number.isFinite(bytes)) return '取得不可';
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KiB (' + bytes + ' B)';
    if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + ' MiB';
    return (bytes / (1024 * 1024 * 1024)).toFixed(2) + ' GiB';
  }

  function formatMs(ms) {
    return Number(ms).toFixed(1) + ' ms (' + (Number(ms) / 1000).toFixed(3) + ' s)';
  }

  function randomBytes(length) {
    if (!window.crypto || typeof window.crypto.getRandomValues !== 'function') {
      throw new Error('Web Crypto getRandomValues が利用できません。');
    }
    const buf = new Uint8Array(length);
    window.crypto.getRandomValues(buf);
    return buf;
  }

  function toUint8Array(val) {
    if (val instanceof Uint8Array) return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
    if (val instanceof ArrayBuffer) return new Uint8Array(val);
    if (ArrayBuffer.isView(val)) return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
    return null;
  }

  function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  function bytesEqual(a, b) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  function containsSubarray(haystack, needle) {
    if (needle.length === 0 || haystack.length < needle.length) return false;
    for (let i = 0; i <= haystack.length - needle.length; i++) {
      let ok = true;
      for (let j = 0; j < needle.length; j++) {
        if (haystack[i + j] !== needle[j]) {
          ok = false;
          break;
        }
      }
      if (ok) return true;
    }
    return false;
  }

  function base64UrlToBytes(b64url) {
    const pad = (4 - (b64url.length % 4)) % 4;
    const b64 = (b64url + '='.repeat(pad)).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function zeroize(buf) {
    if (buf instanceof Uint8Array) buf.fill(0);
  }

  // ========== IndexedDB ラッパー ==========
  function openProtoDb() {
    return new Promise((resolve, reject) => {
      if (!('indexedDB' in window) || !window.indexedDB) {
        reject(new Error('IndexedDB API がこの環境では利用できません。'));
        return;
      }
      const req = window.indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_DIAG)) db.createObjectStore(STORE_DIAG);
        if (!db.objectStoreNames.contains(STORE_WEBAUTHN)) db.createObjectStore(STORE_WEBAUTHN);
        if (!db.objectStoreNames.contains(STORE_PLAINTEXT)) db.createObjectStore(STORE_PLAINTEXT);
      };
      req.onerror = () => reject(req.error || new Error('IndexedDB を開けませんでした。'));
      req.onblocked = () => reject(new Error('IndexedDB の更新が他画面によりブロックされました。'));
      req.onsuccess = () => resolve(req.result);
    });
  }

  async function idbPut(storeName, key, value) {
    const db = await openProtoDb();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).put(value, key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error || new Error('IndexedDB 書き込みトランザクションに失敗しました。'));
        tx.onabort = () => reject(tx.error || new Error('IndexedDB 書き込みトランザクションが中止されました。'));
      });
    } finally {
      db.close();
    }
  }

  async function idbGet(storeName, key) {
    const db = await openProtoDb();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, 'readonly');
        const req = tx.objectStore(storeName).get(key);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error('IndexedDB 読み込みに失敗しました。'));
      });
    } finally {
      db.close();
    }
  }

  async function idbDelete(storeName, key) {
    const db = await openProtoDb();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).delete(key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error || new Error('IndexedDB 削除に失敗しました。'));
        tx.onabort = () => reject(tx.error || new Error('IndexedDB 削除が中止されました。'));
      });
    } finally {
      db.close();
    }
  }

  async function idbClearStore(storeName) {
    const db = await openProtoDb();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error || new Error('IndexedDB クリアに失敗しました。'));
      });
    } finally {
      db.close();
    }
  }

  async function idbGetStoreSummary() {
    const db = await openProtoDb();
    try {
      const storeNames = Array.from(db.objectStoreNames);
      const counts = [];
      for (const name of storeNames) {
        const count = await new Promise((resolve, reject) => {
          const tx = db.transaction(name, 'readonly');
          const req = tx.objectStore(name).count();
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => reject(req.error);
        });
        counts.push({ name, count });
      }
      return { dbName: db.name, dbVersion: db.version, stores: counts };
    } finally {
      db.close();
    }
  }

  // ========== 暗号ユーティリティ (AES-256-GCM / HKDF-SHA-256 / ECDSA) ==========
  async function aesGcmWrap32(wrapKey, plaintext32, aadStr) {
    const nonce = randomBytes(12);
    const aad = new TextEncoder().encode(aadStr);
    const ctBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      wrapKey,
      plaintext32
    );
    return concatBytes(nonce, new Uint8Array(ctBuf)); // 12 + 32 + 16 = 60 bytes
  }

  async function aesGcmUnwrap(wrapKey, boxBytes, aadStr) {
    if (!(boxBytes instanceof Uint8Array) || boxBytes.length < 28) {
      throw new Error('箱のバイト長が不正です。');
    }
    const nonce = boxBytes.subarray(0, 12);
    const ctAndTag = boxBytes.subarray(12);
    const aad = new TextEncoder().encode(aadStr);
    const ptBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      wrapKey,
      ctAndTag
    );
    return new Uint8Array(ptBuf);
  }

  async function deriveWrapKeyFromPrf(prfRawBytes, salt32, infoStr) {
    const baseKey = await crypto.subtle.importKey(
      'raw',
      prfRawBytes,
      'HKDF',
      false,
      ['deriveKey']
    );
    const info = new TextEncoder().encode(infoStr);
    return crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: salt32, info },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function sha256Bytes(data) {
    const buf = await crypto.subtle.digest('SHA-256', data);
    return new Uint8Array(buf);
  }

  // ASN.1 DER ECDSA署名 (SEQUENCE { INTEGER r, INTEGER s }) -> IEEE P1363 64バイト (r || s)
  function derEcdsaSigToRawP256(der) {
    const bytes = toUint8Array(der);
    if (!bytes || bytes.length < 8 || bytes[0] !== 0x30) {
      throw new Error('DER署名の先頭タグが不正です。');
    }
    let offset = 1;
    let seqLen = bytes[offset++];
    if (seqLen & 0x80) {
      const lenBytes = seqLen & 0x7f;
      seqLen = 0;
      for (let i = 0; i < lenBytes; i++) seqLen = (seqLen << 8) | bytes[offset++];
    }
    if (bytes[offset++] !== 0x02) throw new Error('DER署名のrタグが不正です。');
    const rLen = bytes[offset++];
    const rBytes = bytes.subarray(offset, offset + rLen);
    offset += rLen;

    if (bytes[offset++] !== 0x02) throw new Error('DER署名のsタグが不正です。');
    const sLen = bytes[offset++];
    const sBytes = bytes.subarray(offset, offset + sLen);

    function toFixed32(intBytes) {
      let start = 0;
      while (start < intBytes.length - 1 && intBytes[start] === 0x00) start++;
      const trimmed = intBytes.subarray(start);
      if (trimmed.length > 32) throw new Error('P-256署名成分が32バイトを超えています。');
      const out = new Uint8Array(32);
      out.set(trimmed, 32 - trimmed.length);
      return out;
    }

    return concatBytes(toFixed32(rBytes), toFixed32(sBytes));
  }

  function parseAuthDataFlags(authData) {
    const bytes = toUint8Array(authData);
    if (!bytes || bytes.length < 37) return null;
    const flags = bytes[32];
    return {
      rpIdHash: bytes.subarray(0, 32),
      up: (flags & 0x01) !== 0,
      uv: (flags & 0x04) !== 0,
      be: (flags & 0x08) !== 0,
      bs: (flags & 0x10) !== 0
    };
  }

  // ========== ステータス表示（トップピル & 端末情報） ==========
  function isStandaloneMode() {
    return (
      (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) ||
      window.navigator.standalone === true
    );
  }

  function updateHeaderPills() {
    $('pill-network').textContent = '通信状態: ' + (navigator.onLine ? 'オンライン' : 'オフライン');
    $('pill-display').textContent = '起動形態: ' + (isStandaloneMode() ? 'standalone（ホーム起動）' : 'ブラウザタブ');
    $('pill-secure').textContent = 'Secure Context: ' + (window.isSecureContext ? 'true' : 'false');
  }

  function renderDeviceInfo() {
    const platform =
      (navigator.userAgentData && navigator.userAgentData.platform) ||
      navigator.platform ||
      '不明';
    const tz = (() => {
      try {
        return Intl.DateTimeFormat().resolvedOptions().timeZone || '不明';
      } catch (_) {
        return '取得不可';
      }
    })();

    const rows = [
      ['User-Agent', navigator.userAgent || '不明', true],
      ['platform', platform, true],
      ['画面サイズ (screen)', window.screen.width + ' × ' + window.screen.height + ' (DPR ' + window.devicePixelRatio + ')', true],
      ['表示領域 (viewport)', window.innerWidth + ' × ' + window.innerHeight, true],
      ['表示モード', isStandaloneMode() ? 'standalone' : 'browser', true],
      ['Origin / Path', location.origin + location.pathname, true],
      ['Secure Context', String(Boolean(window.isSecureContext)), true],
      ['オンライン状態', navigator.onLine ? 'オンライン (true)' : 'オフライン (false)', false],
      ['CPUコア / メモリ目安', (navigator.hardwareConcurrency || '不明') + ' コア / ' + (navigator.deviceMemory ? navigator.deviceMemory + ' GiB目安' : '非公開'), true],
      ['言語 / タイムゾーン', (navigator.language || '不明') + ' / ' + tz, true],
      ['診断起動時刻', new Date().toLocaleString('ja-JP'), true]
    ];
    renderKv($('device-info'), rows);
  }

  // ========== 起動時自己テスト ==========
  async function runSelfTests() {
    const listEl = $('selftest-list');
    const summaryEl = $('selftest-summary');
    setBadge(summaryEl, 'info', '実行中...');
    clearEl(listEl);

    const results = [];

    // 1. Web Crypto
    results.push(await (async () => {
      const name = '1. Web Crypto 利用可否';
      try {
        if (!window.isSecureContext) {
          return { name, status: 'ng', detail: 'Secure Context（HTTPS または localhost）ではないため Web Crypto Subtle API が利用できません。' };
        }
        if (!window.crypto || !window.crypto.subtle || typeof window.crypto.getRandomValues !== 'function') {
          return { name, status: 'ng', detail: 'window.crypto.subtle または getRandomValues が利用できません。' };
        }
        const keyBytes = randomBytes(32);
        const testPlain = randomBytes(32);
        const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
        const box = await aesGcmWrap32(aesKey, testPlain, 'MM1/selftest');
        const opened = await aesGcmUnwrap(aesKey, box, 'MM1/selftest');
        const matched = bytesEqual(testPlain, opened);
        zeroize(keyBytes);
        zeroize(testPlain);
        zeroize(opened);
        if (!matched || box.length !== 60) {
          return { name, status: 'ng', detail: 'AES-256-GCM 往復検証に失敗しました（箱長=' + box.length + '）。' };
        }
        return { name, status: 'ok', detail: '利用可能（getRandomValues・AES-256-GCM 往復検証成功、箱長60バイト）。' };
      } catch (err) {
        return { name, status: 'ng', detail: '失敗理由: ' + (err && err.message ? err.message : String(err)) };
      }
    })());

    // 2. IndexedDB 読み書き往復（架空データ）
    results.push(await (async () => {
      const name = '2. IndexedDB 読み書き往復（架空データ）';
      try {
        const probeVal = {
          kind: 'selftest-dummy',
          token: 'dummy-' + Date.now(),
          bytesLen: 16
        };
        await idbPut(STORE_DIAG, 'selftest-roundtrip', probeVal);
        const readBack = await idbGet(STORE_DIAG, 'selftest-roundtrip');
        if (!readBack || readBack.token !== probeVal.token) {
          return { name, status: 'ng', detail: '書き込み後の読み戻し値が一致しませんでした。' };
        }
        return { name, status: 'ok', detail: '成功（DB "' + DB_NAME + '" へ架空データを書き込み・別取引で読み戻し一致）。' };
      } catch (err) {
        return { name, status: 'ng', detail: '失敗理由: ' + (err && err.message ? err.message : String(err)) };
      }
    })());

    // 3. Service Worker 登録状態
    results.push(await (async () => {
      const name = '3. Service Worker 登録状態';
      try {
        if (!('serviceWorker' in navigator)) {
          return { name, status: 'ng', detail: 'このブラウザは Service Worker に対応していません。' };
        }
        if (!window.isSecureContext) {
          return { name, status: 'ng', detail: 'Secure Context（HTTPS または localhost）ではないため登録できません。' };
        }
        swRegistration = await navigator.serviceWorker.register('./sw.js', { scope: './' });
        const hasController = Boolean(navigator.serviceWorker.controller);
        const stateText = swRegistration.active
          ? 'active'
          : swRegistration.waiting
            ? 'waiting'
            : swRegistration.installing
              ? 'installing'
              : '未確定';
        return {
          name,
          status: 'ok',
          detail: '登録済み（状態: ' + stateText + '、controller: ' + (hasController ? '制御中' : '初回のため未制御・次回再読込で有効') + '）。'
        };
      } catch (err) {
        return { name, status: 'ng', detail: '失敗理由: ' + (err && err.message ? err.message : String(err)) };
      }
    })());

    // 4. WebAuthn 利用可否
    results.push(await (async () => {
      const name = '4. WebAuthn 利用可否';
      try {
        if (!window.isSecureContext) {
          return { name, status: 'ng', detail: 'Secure Context ではないため WebAuthn を利用できません。' };
        }
        if (!window.PublicKeyCredential || !navigator.credentials) {
          return { name, status: 'ng', detail: 'PublicKeyCredential API が利用できません。' };
        }
        let uvpa = null;
        if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function') {
          uvpa = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
        }
        let capPrf = '未照会';
        if (typeof PublicKeyCredential.getClientCapabilities === 'function') {
          try {
            const caps = await PublicKeyCredential.getClientCapabilities();
            if (caps && 'extension:prf' in caps) {
              capPrf = String(caps['extension:prf']);
            }
          } catch (_) {
            capPrf = '照会不可';
          }
        }
        if (uvpa === false) {
          return {
            name,
            status: 'warn',
            detail: 'WebAuthn API は存在しますが、ユーザー検証付きプラットフォーム認証器（指紋/画面ロック等）が利用不可（false）と応答しました。'
          };
        }
        return {
          name,
          status: 'ok',
          detail: '利用可能（UVプラットフォーム認証器: ' + String(uvpa) + '、extension:prf 申告: ' + capPrf + '）。実際のPRF可否はP4〜P6で実測してください。'
        };
      } catch (err) {
        return { name, status: 'ng', detail: '失敗理由: ' + (err && err.message ? err.message : String(err)) };
      }
    })());

    // 5. Storage API (persisted / estimate)
    results.push(await (async () => {
      const name = '5. Storage API（persisted / estimate）照会結果';
      try {
        if (!navigator.storage) {
          return { name, status: 'ng', detail: 'navigator.storage がこの環境では利用できません。' };
        }
        const persisted = typeof navigator.storage.persisted === 'function'
          ? await navigator.storage.persisted()
          : null;
        const est = typeof navigator.storage.estimate === 'function'
          ? await navigator.storage.estimate()
          : null;
        const estText = est
          ? ('使用量 ' + formatBytes(est.usage) + ' / 上限目安 ' + formatBytes(est.quota))
          : 'estimate未対応';
        return {
          name,
          status: 'ok',
          detail: '照会成功（persisted: ' + (persisted === null ? '未対応' : String(persisted)) + '、' + estText + '）。'
        };
      } catch (err) {
        return { name, status: 'ng', detail: '失敗理由: ' + (err && err.message ? err.message : String(err)) };
      }
    })());

    // 6. Web Locks 利用可否
    results.push(await (async () => {
      const name = '6. Web Locks 利用可否';
      try {
        if (!navigator.locks || typeof navigator.locks.request !== 'function') {
          return { name, status: 'ng', detail: 'navigator.locks API がこの環境では利用できません。' };
        }
        const acquired = await navigator.locks.request('my-memo-proto-selftest-lock', { mode: 'exclusive' }, () => true);
        if (!acquired) {
          return { name, status: 'ng', detail: '排他ロックの取得検証に失敗しました。' };
        }
        return { name, status: 'ok', detail: '利用可能（排他ロック取得・解放の往復確認に成功）。' };
      } catch (err) {
        return { name, status: 'ng', detail: '失敗理由: ' + (err && err.message ? err.message : String(err)) };
      }
    })());

    let okCount = 0;
    let warnCount = 0;
    let ngCount = 0;
    for (const item of results) {
      if (item.status === 'ok') okCount++;
      else if (item.status === 'warn') warnCount++;
      else ngCount++;

      const li = document.createElement('li');
      li.className = 'selftest-item';

      const head = document.createElement('div');
      head.className = 'selftest-head';

      const nameEl = document.createElement('span');
      nameEl.className = 'selftest-name';
      nameEl.textContent = item.name;

      const badgeEl = document.createElement('span');
      const label = item.status === 'ok' ? 'OK' : item.status === 'warn' ? '注意' : '失敗';
      setBadge(badgeEl, item.status, label);

      head.appendChild(nameEl);
      head.appendChild(badgeEl);

      const detailEl = document.createElement('div');
      detailEl.className = 'selftest-detail';
      detailEl.textContent = item.detail;

      li.appendChild(head);
      li.appendChild(detailEl);
      listEl.appendChild(li);
    }

    if (ngCount > 0) {
      setBadge(summaryEl, 'ng', results.length + '項目中 ' + ngCount + '件失敗');
    } else if (warnCount > 0) {
      setBadge(summaryEl, 'warn', results.length + '項目中 OK:' + okCount + ' 注意:' + warnCount);
    } else {
      setBadge(summaryEl, 'ok', '全' + results.length + '項目 OK');
    }
  }

  // ========== P1: マニフェスト・インストール ==========
  async function initP1() {
    const robotsMeta = document.querySelector('meta[name="robots"]');
    const robotsVal = robotsMeta ? robotsMeta.getAttribute('content') : '未設定';

    try {
      const res = await fetch('./manifest.webmanifest', { cache: 'no-cache' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const manifest = await res.json();
      const baseUrl = new URL('./manifest.webmanifest', location.href);
      const resolvedId = manifest.id ? new URL(manifest.id, location.origin).href : '未設定';
      const resolvedStart = manifest.start_url ? new URL(manifest.start_url, baseUrl).href : '未設定';
      const resolvedScope = manifest.scope ? new URL(manifest.scope, baseUrl).href : '未設定';
      const iconsSummary = Array.isArray(manifest.icons)
        ? manifest.icons.map((ic) => ic.sizes + ' (' + (ic.purpose || 'any') + ')').join(', ')
        : 'なし';

      renderKv($('p1-manifest-info'), [
        ['manifest id', (manifest.id || '未設定') + ' → ' + resolvedId, true],
        ['name / short_name', (manifest.name || '-') + ' / ' + (manifest.short_name || '-'), false],
        ['display（表示モード）', manifest.display || '未設定', true],
        ['start_url（解決後）', (manifest.start_url || '-') + ' → ' + resolvedStart, true],
        ['scope（解決後）', (manifest.scope || '-') + ' → ' + resolvedScope, true],
        ['登録アイコン', iconsSummary, true],
        ['noindex 指定', robotsVal, true],
        ['現在の起動状態', isStandaloneMode() ? 'standalone（独立画面）' : 'ブラウザタブ', false]
      ]);
    } catch (err) {
      renderKv($('p1-manifest-info'), [
        ['manifest 読み込み', '失敗: ' + (err && err.message ? err.message : String(err)), false],
        ['noindex 指定', robotsVal, true]
      ]);
    }

    updateP1InstallUi();
  }

  function updateP1InstallUi(customMsg) {
    const btn = $('btn-p1-install');
    const badge = $('p1-install-badge');
    const result = $('p1-result');

    if (isStandaloneMode()) {
      btn.disabled = true;
      btn.textContent = 'ホーム画面に追加（standalone起動中）';
      setBadge(badge, 'ok', 'standalone起動済み');
      result.textContent = customMsg || '現在 standalone モード（ホーム画面アイコンからの独立画面）で起動しています。';
      return;
    }

    if (deferredInstallPrompt) {
      btn.disabled = false;
      btn.textContent = 'ホーム画面に追加';
      setBadge(badge, 'ok', 'インストール可能');
      result.textContent = customMsg || 'beforeinstallprompt を受信済みです。「ホーム画面に追加」ボタンからインストール確認を実行できます。';
    } else {
      btn.disabled = true;
      btn.textContent = 'ホーム画面に追加（イベント未発火）';
      setBadge(badge, 'warn', 'イベント待機中');
      result.textContent = customMsg || 'beforeinstallprompt は未発火です（すでにインストール済み・非対応環境・または条件未達の場合があります。Chromeのメニューから「ホーム画面に追加」も確認できます）。';
    }
  }

  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    deferredInstallPrompt = event;
    updateP1InstallUi();
  });

  window.addEventListener('appinstalled', () => {
    deferredInstallPrompt = null;
    setBadge($('p1-install-badge'), 'ok', 'インストール完了');
    $('btn-p1-install').disabled = true;
    $('btn-p1-install').textContent = 'ホーム画面に追加（完了済み）';
    $('p1-result').textContent = 'appinstalled イベントを受信しました。ホーム画面からアイコン起動して P1/P2 を確認してください。';
  });

  async function onP1InstallClick() {
    if (!deferredInstallPrompt) {
      updateP1InstallUi('beforeinstallprompt が保持されていないため実行できません。');
      return;
    }
    try {
      deferredInstallPrompt.prompt();
      const choice = await deferredInstallPrompt.userChoice;
      deferredInstallPrompt = null;
      if (choice && choice.outcome === 'accepted') {
        updateP1InstallUi('利用者がインストールを承認しました（outcome: accepted）。');
      } else {
        updateP1InstallUi('インストールがキャンセルされました（outcome: ' + (choice ? choice.outcome : '不明') + '）。');
      }
    } catch (err) {
      updateP1InstallUi('インストール呼び出し失敗: ' + (err && err.message ? err.message : String(err)));
    }
  }

  // ========== P2 / P3: Service Worker & Cache ==========
  function querySwVersion(worker) {
    return new Promise((resolve) => {
      if (!worker) {
        resolve(null);
        return;
      }
      const ch = new MessageChannel();
      const timer = setTimeout(() => resolve(null), 1500);
      ch.port1.onmessage = (ev) => {
        clearTimeout(timer);
        resolve(ev.data || null);
      };
      try {
        worker.postMessage({ type: 'GET_VERSION' }, [ch.port2]);
      } catch (_) {
        clearTimeout(timer);
        resolve(null);
      }
    });
  }

  async function refreshP2P3(statusNote) {
    const infoEl = $('p2p3-info');
    const badgeEl = $('p2p3-sw-badge');
    const resultEl = $('p2p3-result');

    if (!('serviceWorker' in navigator)) {
      setBadge(badgeEl, 'ng', '非対応');
      renderKv(infoEl, [['Service Worker', 'このブラウザでは利用できません。', false]]);
      resultEl.textContent = 'Service Worker API が非対応です。';
      return;
    }

    try {
      const reg = swRegistration || (await navigator.serviceWorker.getRegistration('./'));
      swRegistration = reg || null;

      const controller = navigator.serviceWorker.controller;
      const activeVer = reg && reg.active ? await querySwVersion(reg.active) : null;
      const waitingVer = reg && reg.waiting ? await querySwVersion(reg.waiting) : null;

      let cacheNamesText = '取得不可';
      if ('caches' in window) {
        const names = await caches.keys();
        if (names.length === 0) {
          cacheNamesText = '（キャッシュなし）';
        } else {
          const parts = [];
          for (const n of names) {
            const c = await caches.open(n);
            const entries = await c.keys();
            parts.push(n + ' (' + entries.length + '件)');
          }
          cacheNamesText = parts.join(', ');
        }
      }

      const regState = !reg
        ? '未登録'
        : [
            reg.active ? 'active:' + reg.active.state : null,
            reg.waiting ? 'waiting:' + reg.waiting.state : null,
            reg.installing ? 'installing:' + reg.installing.state : null
          ].filter(Boolean).join(' / ') || '登録あり（ワーカーなし）';

      renderKv(infoEl, [
        ['画面アプリ版', 'v' + APP_VERSION, true],
        ['SW 登録状態', regState, true],
        ['SW scope', reg ? reg.scope : 'なし', true],
        ['controller', controller ? ('制御中 (' + controller.state + ')') : 'なし（初回読込直後は再読込後に制御開始）', false],
        ['active SW 版', activeVer ? ('v' + activeVer.version + ' / ' + activeVer.cacheName) : '応答なし', true],
        ['waiting SW 版', waitingVer ? ('v' + waitingVer.version + ' / ' + waitingVer.cacheName) : 'なし', true],
        ['キャッシュ名一覧', cacheNamesText, true],
        ['オンライン状態', navigator.onLine ? 'オンライン' : 'オフライン', false]
      ]);

      if (reg && reg.waiting) {
        setBadge(badgeEl, 'warn', '新版待機中');
      } else if (controller) {
        setBadge(badgeEl, 'ok', '制御中');
      } else if (reg && reg.active) {
        setBadge(badgeEl, 'warn', '再読込待ち');
      } else {
        setBadge(badgeEl, 'info', '登録中');
      }

      if (statusNote) {
        resultEl.textContent = statusNote;
      } else {
        resultEl.textContent = '現在版: v' + APP_VERSION + (activeVer ? (' / active SW: v' + activeVer.version) : '') +
          (reg && reg.waiting ? '（新版のSWが待機中です。全画面を閉じて再起動すると切替わります）' : '');
      }
    } catch (err) {
      setBadge(badgeEl, 'ng', '取得エラー');
      resultEl.textContent = 'Service Worker 状態取得エラー: ' + (err && err.message ? err.message : String(err));
    }
  }

  async function onP3CheckUpdate() {
    const resultEl = $('p2p3-result');
    if (!('serviceWorker' in navigator)) {
      resultEl.textContent = 'Service Worker が非対応のため更新確認できません。';
      return;
    }
    try {
      const reg = swRegistration || (await navigator.serviceWorker.getRegistration('./'));
      if (!reg) {
        resultEl.textContent = 'Service Worker が未登録です。';
        return;
      }
      resultEl.textContent = '更新を確認中 (registration.update()) ...';
      await reg.update();

      const activeVer = reg.active ? await querySwVersion(reg.active) : null;
      const waitingVer = reg.waiting ? await querySwVersion(reg.waiting) : null;

      let msg = '更新確認完了（現在画面版: v' + APP_VERSION +
        ' / active SW: ' + (activeVer ? 'v' + activeVer.version : '不明') + '）。\n';
      if (reg.installing) {
        msg += '新しい Service Worker をインストール中です。全資産の取得に成功すれば待機状態になります。';
      } else if (reg.waiting) {
        msg += '新しい Service Worker（' + (waitingVer ? 'v' + waitingVer.version : '新版') +
          '）が待機中です。編集中・試験中の強制再読込は行わないため、全画面を閉じた後の次回起動で切り替わります。';
      } else {
        msg += '利用可能な新版はありません（現行版が最新です）。';
      }
      await refreshP2P3(msg);
      await refreshP10Views();
    } catch (err) {
      const msg = '更新確認に失敗しました（オフラインまたは取得失敗。現行版を維持しています）: ' +
        (err && err.message ? err.message : String(err));
      await refreshP2P3(msg);
    }
  }

  // ========== P4 / P5 / P6: WebAuthn PRF 診断 ==========
  async function loadWebAuthnState() {
    try {
      return (await idbGet(STORE_WEBAUTHN, 'state')) || null;
    } catch (_) {
      return null;
    }
  }

  async function saveWebAuthnState(state) {
    await idbPut(STORE_WEBAUTHN, 'state', state);
  }

  async function refreshP4StateUi() {
    const state = await loadWebAuthnState();
    const hasCred = Boolean(state && state.credId instanceof Uint8Array && state.credId.length > 0);
    const hasEnv = Boolean(state && state.envelopeBox instanceof Uint8Array && state.envelopeBox.length > 0);

    $('btn-p4-auth').disabled = !hasCred || webAuthnBusy;
    $('btn-p5-envelope').disabled = !hasCred || webAuthnBusy;
    $('btn-p5-reopen').disabled = !(hasCred && hasEnv) || webAuthnBusy;
    $('btn-p6-alt').disabled = !(hasCred && hasEnv) || webAuthnBusy;

    if (hasCred && hasEnv) {
      setBadge($('p4-state-badge'), 'ok', '登録済・封筒あり');
    } else if (hasCred) {
      setBadge($('p4-state-badge'), 'info', '登録済み');
    } else {
      setBadge($('p4-state-badge'), 'warn', '未登録');
    }

    renderKv($('p4-saved-info'), [
      ['保存済み資格情報ID', hasCred ? ('あり（長さ: ' + state.credId.length + ' bytes ※生値は非表示）') : 'なし', false],
      ['登録時の prf.enabled', hasCred ? String(state.prfEnabledOnCreate) : '未登録', true],
      ['ES256公開鍵', hasCred && state.publicKeySpki ? ('保持あり（' + state.publicKeySpki.length + ' bytes ※生値は非表示）') : '未保持', false],
      ['保存済み試験封筒', hasEnv ? ('あり（箱長: ' + state.envelopeBox.length + ' bytes、期待値 60 bytes）') : 'なし', false]
    ]);
  }

  async function runPrfAssertion(credId, prfInputBytes, savedSpki) {
    const challenge = randomBytes(32);
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge,
        rpId: location.hostname,
        allowCredentials: [
          {
            type: 'public-key',
            id: credId
          }
        ],
        userVerification: 'required',
        extensions: {
          prf: {
            eval: {
              first: prfInputBytes
            }
          }
        }
      }
    });

    if (!assertion || !assertion.response) {
      throw new Error('認証応答を取得できませんでした。');
    }

    // 1. clientDataJSON 検証
    const clientDataBytes = toUint8Array(assertion.response.clientDataJSON);
    const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
    const returnedChallenge = base64UrlToBytes(clientData.challenge || '');
    const challengeMatch = bytesEqual(challenge, returnedChallenge);
    const originMatch = clientData.origin === location.origin;
    const typeMatch = clientData.type === 'webauthn.get';

    // 2. authenticatorData 検証
    const authData = toUint8Array(assertion.response.authenticatorData);
    const flags = parseAuthDataFlags(authData);
    const expectedRpHash = await sha256Bytes(new TextEncoder().encode(location.hostname));
    const rpHashMatch = flags ? bytesEqual(flags.rpIdHash, expectedRpHash) : false;

    // 3. 返却IDの一致確認（値そのものは表示しない）
    const rawId = toUint8Array(assertion.rawId);
    const idMatch = bytesEqual(credId, rawId);

    // 4. 署名検証（ES256 SPKI が保持されている場合）
    let sigVerifyText = '公開鍵未保持のためスキップ';
    let sigVerified = null;
    if (savedSpki instanceof Uint8Array && savedSpki.length > 0) {
      try {
        const pubKey = await crypto.subtle.importKey(
          'spki',
          savedSpki,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify']
        );
        const clientDataHash = await sha256Bytes(clientDataBytes);
        const signedPayload = concatBytes(authData, clientDataHash);
        const rawSig = derEcdsaSigToRawP256(assertion.response.signature);
        sigVerified = await crypto.subtle.verify(
          { name: 'ECDSA', hash: 'SHA-256' },
          pubKey,
          rawSig,
          signedPayload
        );
        sigVerifyText = sigVerified ? '一致 (true)' : '不一致 (false)';
      } catch (sigErr) {
        sigVerified = false;
        sigVerifyText = '検証エラー (' + (sigErr && sigErr.message ? sigErr.message : '詳細不明') + ')';
      }
    }

    // 5. PRF出力取得
    const ext = typeof assertion.getClientExtensionResults === 'function'
      ? assertion.getClientExtensionResults()
      : null;
    const prfFirstRaw = ext && ext.prf && ext.prf.results && ext.prf.results.first
      ? toUint8Array(ext.prf.results.first)
      : null;

    return {
      prfBytes: prfFirstRaw ? new Uint8Array(prfFirstRaw) : null,
      checks: {
        typeMatch,
        challengeMatch,
        originMatch,
        rpHashMatch,
        idMatch,
        up: flags ? flags.up : null,
        uv: flags ? flags.uv : null,
        be: flags ? flags.be : null,
        bs: flags ? flags.bs : null,
        sigVerified,
        sigVerifyText
      }
    };
  }

  function formatAssertionChecks(c) {
    const lines = [
      '・要求照合: type=' + c.typeMatch + ', challenge=' + c.challengeMatch + ', origin=' + c.originMatch + ', rpIdHash=' + c.rpHashMatch + ', credId一致=' + c.idMatch,
      '・認証器フラグ: UP=' + c.up + ', UV=' + c.uv + ', BE(バックアップ可能)=' + c.be + ', BS(バックアップ済)=' + c.bs,
      '・ES256署名検証: ' + c.sigVerifyText
    ];
    if (c.be === true || c.bs === true) {
      lines.push('  ※注意: BEまたはBSがtrueです（設計第1.4節の端末限定条件に抵触する可能性あり。実機記録に残してください）。');
    }
    return lines.join('\n');
  }

  async function onP4Register() {
    if (webAuthnBusy) return;
    const resultEl = $('p4p5p6-result');
    if (!window.PublicKeyCredential || !navigator.credentials) {
      resultEl.textContent = 'WebAuthn API がこの環境では利用できません。';
      return;
    }

    webAuthnBusy = true;
    await refreshP4StateUi();
    resultEl.textContent = 'P4: プラットフォーム認証器で資格情報を登録中（UV required / PRF要求）...';

    try {
      const challenge = randomBytes(32);
      const cred = await navigator.credentials.create({
        publicKey: {
          challenge,
          rp: {
            name: 'My Memo',
            id: location.hostname
          },
          user: {
            id: DUMMY_USER_HANDLE,
            name: 'prototype-test-user',
            displayName: 'My Memo Prototype Test'
          },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 }
          ],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            userVerification: 'required',
            residentKey: 'discouraged'
          },
          attestation: 'none',
          extensions: {
            prf: {}
          }
        }
      });

      if (!cred || !cred.rawId) {
        throw new Error('資格情報の作成応答が空でした。');
      }

      const credId = new Uint8Array(toUint8Array(cred.rawId));
      const ext = typeof cred.getClientExtensionResults === 'function'
        ? cred.getClientExtensionResults()
        : null;
      const prfEnabled = ext && ext.prf && typeof ext.prf.enabled === 'boolean'
        ? ext.prf.enabled
        : '未返却 (undefined)';

      let publicKeySpki = null;
      let publicKeyAlg = '未取得';
      if (cred.response && typeof cred.response.getPublicKey === 'function') {
        const spki = cred.response.getPublicKey();
        if (spki) publicKeySpki = new Uint8Array(toUint8Array(spki));
      }
      if (cred.response && typeof cred.response.getPublicKeyAlgorithm === 'function') {
        publicKeyAlg = String(cred.response.getPublicKeyAlgorithm());
      }

      let regFlagsText = 'getAuthenticatorData非対応';
      if (cred.response && typeof cred.response.getAuthenticatorData === 'function') {
        const ad = cred.response.getAuthenticatorData();
        const flags = parseAuthDataFlags(ad);
        if (flags) {
          regFlagsText = 'UP=' + flags.up + ', UV=' + flags.uv + ', BE=' + flags.be + ', BS=' + flags.bs;
        }
      }

      await saveWebAuthnState({
        credId,
        prfEnabledOnCreate: prfEnabled,
        publicKeySpki,
        envelopeBox: null,
        hkdfSalt: null,
        dummyKeyHash: null,
        createdAt: Date.now()
      });

      const lines = [
        '【P4 登録完了】',
        '・prf.enabled: ' + String(prfEnabled),
        '・資格情報IDバイト長: ' + credId.length + ' bytes（ID生値は非表示・非ログ）',
        '・公開鍵アルゴリズム: ' + publicKeyAlg + '（ES256=-7） / SPKI長: ' + (publicKeySpki ? publicKeySpki.length + ' bytes' : '未取得'),
        '・登録時フラグ: ' + regFlagsText,
        '※登録応答の prf.enabled だけでは合格にせず、次に「P4/P5: 認証（固定PRF入力）」で実出力32バイトを確認してください。'
      ];
      resultEl.textContent = lines.join('\n');
    } catch (err) {
      resultEl.textContent = '【P4 登録失敗】\n理由: ' + (err && err.name ? err.name + ': ' : '') + (err && err.message ? err.message : String(err));
    } finally {
      webAuthnBusy = false;
      await refreshP4StateUi();
      await refreshP10Views();
    }
  }

  async function onP4Auth() {
    if (webAuthnBusy) return;
    const resultEl = $('p4p5p6-result');
    const state = await loadWebAuthnState();
    if (!state || !(state.credId instanceof Uint8Array)) {
      resultEl.textContent = '先に「P4: 登録（PRF要求）」を実行してください。';
      return;
    }

    webAuthnBusy = true;
    await refreshP4StateUi();
    resultEl.textContent = 'P4/P5: 固定PRF入力で認証テストを実行中...';

    let prfBytes = null;
    try {
      const res = await runPrfAssertion(state.credId, FIXED_PRF_INPUT, state.publicKeySpki);
      prfBytes = res.prfBytes;
      const hasPrf = Boolean(prfBytes && prfBytes.length > 0);
      const prfLen = prfBytes ? prfBytes.length : 0;

      const lines = [
        '【P4/P5 認証結果】',
        '・PRF出力の有無: ' + (hasPrf ? 'あり (true)' : 'なし (false)'),
        '・PRF出力バイト長: ' + prfLen + ' bytes（期待値: 32 bytes） ※出力値は非表示・即時ゼロ消去済み',
        '・資格情報IDバイト長: ' + state.credId.length + ' bytes（生値非表示）',
        formatAssertionChecks(res.checks)
      ];
      resultEl.textContent = lines.join('\n');
    } catch (err) {
      resultEl.textContent = '【P4/P5 認証失敗】\n理由: ' + (err && err.name ? err.name + ': ' : '') + (err && err.message ? err.message : String(err));
    } finally {
      zeroize(prfBytes);
      webAuthnBusy = false;
      await refreshP4StateUi();
    }
  }

  async function onP5EnvelopeTest() {
    if (webAuthnBusy) return;
    const resultEl = $('p4p5p6-result');
    const state = await loadWebAuthnState();
    if (!state || !(state.credId instanceof Uint8Array)) {
      resultEl.textContent = '先に「P4: 登録（PRF要求）」を実行してください。';
      return;
    }

    webAuthnBusy = true;
    await refreshP4StateUi();
    resultEl.textContent = 'P5 封筒テスト (1/2): 初回認証してPRF出力からラップ鍵を導出し、架空32バイト鍵を包んでいます...';

    let prf1 = null;
    let prf2 = null;
    let dummyKey = null;
    let openedKey = null;

    try {
      // 1回目認証: ラップ鍵導出 -> 架空32バイト鍵を包む
      const res1 = await runPrfAssertion(state.credId, FIXED_PRF_INPUT, state.publicKeySpki);
      prf1 = res1.prfBytes;
      if (!prf1 || prf1.length !== 32) {
        throw new Error('1回目認証で32バイトのPRF出力が得られませんでした（取得長: ' + (prf1 ? prf1.length : 0) + ' bytes）。');
      }

      const hkdfSalt = randomBytes(32);
      const wrapKey1 = await deriveWrapKeyFromPrf(prf1, hkdfSalt, 'MM1/B-proto-key');
      zeroize(prf1);
      prf1 = null;

      dummyKey = randomBytes(32);
      const dummyKeyHash = await sha256Bytes(dummyKey);
      const envelopeBox = await aesGcmWrap32(wrapKey1, dummyKey, 'MM1/B-proto-box');
      zeroize(dummyKey);
      dummyKey = null;

      // 再起動・機内モード後の P5 試験にも使えるよう、箱・salt・検証ハッシュ（生鍵は保存しない）を保存
      const updatedState = Object.assign({}, state, {
        envelopeBox,
        hkdfSalt,
        dummyKeyHash
      });
      await saveWebAuthnState(updatedState);

      resultEl.textContent =
        'P5 封筒テスト (2/2): 封筒を作成しました（箱長: ' + envelopeBox.length +
        ' bytes）。続けて別チャレンジで再認証し、開封できるか検証します...';

      // 2回目認証: 別チャレンジで再認証 -> 同じ箱を開封
      const res2 = await runPrfAssertion(state.credId, FIXED_PRF_INPUT, state.publicKeySpki);
      prf2 = res2.prfBytes;
      if (!prf2 || prf2.length !== 32) {
        throw new Error('2回目再認証で32バイトのPRF出力が得られませんでした（取得長: ' + (prf2 ? prf2.length : 0) + ' bytes）。');
      }

      const wrapKey2 = await deriveWrapKeyFromPrf(prf2, hkdfSalt, 'MM1/B-proto-key');
      zeroize(prf2);
      prf2 = null;

      openedKey = await aesGcmUnwrap(wrapKey2, envelopeBox, 'MM1/B-proto-box');
      const openedHash = await sha256Bytes(openedKey);
      const openedLen = openedKey.length;
      const keyMatched = bytesEqual(dummyKeyHash, openedHash);
      zeroize(openedKey);
      openedKey = null;

      const lines = [
        '【P5 封筒テスト完了】',
        '・封筒（AES-256-GCM箱）長さ: ' + envelopeBox.length + ' bytes（期待値: 60 bytes = nonce 12B + 暗号文 32B + タグ 16B）',
        '・別チャレンジ再認証での開封成否: ' + (keyMatched ? '成功（復号鍵一致）' : '失敗（復号鍵不一致）'),
        '・復号した試験鍵のバイト長: ' + openedLen + ' bytes（期待値: 32 bytes） ※鍵生値は非表示・ゼロ消去済み',
        '・2回目認証の検証結果:',
        formatAssertionChecks(res2.checks),
        '※この封筒は IndexedDB に保存済みです。画面終了・再起動・機内モード後に「P5: 保存済み封筒を再認証開封」も確認できます。'
      ];
      resultEl.textContent = lines.join('\n');
    } catch (err) {
      resultEl.textContent = '【P5 封筒テスト失敗】\n理由: ' + (err && err.name ? err.name + ': ' : '') + (err && err.message ? err.message : String(err));
    } finally {
      zeroize(prf1);
      zeroize(prf2);
      zeroize(dummyKey);
      zeroize(openedKey);
      webAuthnBusy = false;
      await refreshP4StateUi();
      await refreshP10Views();
    }
  }

  async function onP5ReopenSaved() {
    if (webAuthnBusy) return;
    const resultEl = $('p4p5p6-result');
    const state = await loadWebAuthnState();
    if (!state || !(state.credId instanceof Uint8Array) || !(state.envelopeBox instanceof Uint8Array)) {
      resultEl.textContent = '保存済みの封筒がありません。先に「P5: 封筒テスト」を実行してください。';
      return;
    }

    webAuthnBusy = true;
    await refreshP4StateUi();
    resultEl.textContent = 'P5: 保存済み封筒（' + state.envelopeBox.length + ' bytes）を新規チャレンジで再認証開封中...';

    let prfBytes = null;
    let openedKey = null;
    try {
      const res = await runPrfAssertion(state.credId, FIXED_PRF_INPUT, state.publicKeySpki);
      prfBytes = res.prfBytes;
      if (!prfBytes || prfBytes.length !== 32) {
        throw new Error('32バイトのPRF出力が得られませんでした（取得長: ' + (prfBytes ? prfBytes.length : 0) + ' bytes）。');
      }
      const wrapKey = await deriveWrapKeyFromPrf(prfBytes, state.hkdfSalt, 'MM1/B-proto-key');
      zeroize(prfBytes);
      prfBytes = null;

      openedKey = await aesGcmUnwrap(wrapKey, state.envelopeBox, 'MM1/B-proto-box');
      const openedHash = await sha256Bytes(openedKey);
      const openedLen = openedKey.length;
      const matched = bytesEqual(state.dummyKeyHash, openedHash);
      zeroize(openedKey);
      openedKey = null;

      const lines = [
        '【P5 保存済み封筒の再認証開封 結果】',
        '・通信状態: ' + (navigator.onLine ? 'オンライン' : 'オフライン（機内モード等）'),
        '・封筒バイト長: ' + state.envelopeBox.length + ' bytes',
        '・開封成否: ' + (matched ? '成功（元の架空32バイト鍵と一致）' : '失敗（一致しません）'),
        '・復号鍵長: ' + openedLen + ' bytes（生値は非表示・ゼロ消去済み）',
        formatAssertionChecks(res.checks)
      ];
      resultEl.textContent = lines.join('\n');
    } catch (err) {
      resultEl.textContent = '【P5 保存済み封筒の再認証開封 失敗】\n理由: ' + (err && err.name ? err.name + ': ' : '') + (err && err.message ? err.message : String(err));
    } finally {
      zeroize(prfBytes);
      zeroize(openedKey);
      webAuthnBusy = false;
      await refreshP4StateUi();
    }
  }

  async function onP6AltInputTest() {
    if (webAuthnBusy) return;
    const resultEl = $('p4p5p6-result');
    const state = await loadWebAuthnState();
    if (!state || !(state.credId instanceof Uint8Array) || !(state.envelopeBox instanceof Uint8Array)) {
      resultEl.textContent = '保存済みの封筒がありません。先に「P5: 封筒テスト」を実行してください。';
      return;
    }

    webAuthnBusy = true;
    await refreshP4StateUi();
    resultEl.textContent = 'P6: 異なるPRF入力で認証し、元の封筒が開かないことを検証中...';

    let prfAlt = null;
    let unexpectedOpened = null;
    try {
      const res = await runPrfAssertion(state.credId, ALT_PRF_INPUT, state.publicKeySpki);
      prfAlt = res.prfBytes;
      if (!prfAlt || prfAlt.length !== 32) {
        throw new Error('別PRF入力での認証で32バイトのPRF出力が得られませんでした（取得長: ' + (prfAlt ? prfAlt.length : 0) + ' bytes）。');
      }

      const altWrapKey = await deriveWrapKeyFromPrf(prfAlt, state.hkdfSalt, 'MM1/B-proto-key');
      zeroize(prfAlt);
      prfAlt = null;

      let rejectedAsExpected = false;
      let rejectReason = '';
      try {
        unexpectedOpened = await aesGcmUnwrap(altWrapKey, state.envelopeBox, 'MM1/B-proto-box');
        rejectedAsExpected = false;
      } catch (decErr) {
        rejectedAsExpected = true;
        rejectReason = (decErr && decErr.name ? decErr.name : 'Error') + (decErr && decErr.message ? ': ' + decErr.message : '');
      }

      const lines = [
        '【P6 別PRF入力テスト 結果】',
        '・別入力でのPRF出力長: 32 bytes（生値は非表示・ゼロ消去済み）',
        '・元の封筒の開封結果: ' + (rejectedAsExpected ? '合格 — 想定どおり開封拒否（' + rejectReason + '）' : '不合格 — 別入力の鍵で開いてしまいました'),
        formatAssertionChecks(res.checks)
      ];
      resultEl.textContent = lines.join('\n');
    } catch (err) {
      resultEl.textContent = '【P6 別PRF入力テスト 中断/失敗】\n理由: ' + (err && err.name ? err.name + ': ' : '') + (err && err.message ? err.message : String(err));
    } finally {
      zeroize(prfAlt);
      zeroize(unexpectedOpened);
      webAuthnBusy = false;
      await refreshP4StateUi();
    }
  }

  async function onP4Clear() {
    if (webAuthnBusy) return;
    try {
      await idbClearStore(STORE_WEBAUTHN);
      $('p4p5p6-result').textContent = '試験用の資格情報ID・封筒データを IndexedDB から消去しました（OS側の資格情報自体はブラウザ/OS管理のため残る場合があります）。';
      await refreshP4StateUi();
      await refreshP10Views();
    } catch (err) {
      $('p4p5p6-result').textContent = '消去エラー: ' + (err && err.message ? err.message : String(err));
    }
  }

  // ========== P7: 永続ストレージ ==========
  async function refreshP7(extraMessage) {
    const infoEl = $('p7-info');
    const badgeEl = $('p7-badge');
    const resultEl = $('p7-result');

    if (!navigator.storage) {
      setBadge(badgeEl, 'ng', '非対応');
      renderKv(infoEl, [['Storage API', 'この環境では利用できません。', false]]);
      resultEl.textContent = 'navigator.storage が未対応のため照会できません。';
      $('btn-p7-persist').disabled = true;
      return;
    }

    try {
      const persisted = typeof navigator.storage.persisted === 'function'
        ? await navigator.storage.persisted()
        : null;
      const est = typeof navigator.storage.estimate === 'function'
        ? await navigator.storage.estimate()
        : null;

      const pct = (est && typeof est.usage === 'number' && typeof est.quota === 'number' && est.quota > 0)
        ? ((est.usage / est.quota) * 100).toFixed(4) + '%'
        : '算出不可';

      renderKv(infoEl, [
        ['persisted() 現在値', persisted === null ? '未対応' : (persisted ? 'true（許可済み）' : 'false（未許可）'), true],
        ['estimate() 使用量', est ? formatBytes(est.usage) : '未対応', true],
        ['estimate() 上限目安', est ? formatBytes(est.quota) : '未対応', true],
        ['使用率', pct, true]
      ]);

      if (persisted === true) {
        setBadge(badgeEl, 'ok', '許可済み (true)');
      } else if (persisted === false) {
        setBadge(badgeEl, 'warn', '未許可 (false)');
      } else {
        setBadge(badgeEl, 'info', '照会不可');
      }

      if (extraMessage) {
        resultEl.textContent = extraMessage;
      } else {
        resultEl.textContent = persisted === true
          ? '永続化は許可されています。サイトデータを消去するとデータも消えることがあります。'
          : persisted === false
            ? '永続化は現在未許可です。「永続化を申請」ボタンで persist() の挙動を確認できます。'
            : 'この環境では永続化の状態を確認できません。';
      }
    } catch (err) {
      setBadge(badgeEl, 'ng', '照会エラー');
      resultEl.textContent = 'Storage API 照会エラー: ' + (err && err.message ? err.message : String(err));
    }
  }

  async function onP7RequestPersist() {
    if (!navigator.storage || typeof navigator.storage.persist !== 'function') {
      await refreshP7('navigator.storage.persist() はこの環境では非対応です。');
      return;
    }
    try {
      const granted = await navigator.storage.persist();
      const rechecked = typeof navigator.storage.persisted === 'function'
        ? await navigator.storage.persisted()
        : null;
      const msg =
        'persist() 申請結果: ' + String(granted) +
        ' / persisted() 再照会結果: ' + String(rechecked) + '\n' +
        (granted
          ? '永続化が許可されました（ホーム画面追加や利用実績により許可されやすくなります）。'
          : '永続化は許可されませんでした（ブラウザ側の判断によるものです。エラーではありません）。');
      await refreshP7(msg);
    } catch (err) {
      await refreshP7('永続化申請エラー: ' + (err && err.message ? err.message : String(err)));
    }
  }

  // ========== P8: Web Locks ==========
  function initP8() {
    const available = Boolean(navigator.locks && typeof navigator.locks.request === 'function');
    setBadge($('p8-badge'), available ? 'ok' : 'ng', available ? '利用可能' : '利用不可');
    renderKv($('p8-info'), [
      ['Web Locks API', available ? '利用可能 (navigator.locks.request)' : '利用不可', true],
      ['2画面同時利用の確認', '実機確認事項（別タブ・分割画面・背面復帰・終了後再開）', false]
    ]);
    $('btn-p8-test').disabled = !available;
    $('p8-result').textContent = available
      ? 'Web Locks API が利用可能です。「Web Locks 排他動作テスト」で同一ロックの競合拒否を確認できます。'
      : 'Web Locks API が利用できないため、同時利用の排他制御を別手段または単一画面制限で検討する必要があります。';
  }

  async function onP8TestLocks() {
    const resultEl = $('p8-result');
    if (!navigator.locks || typeof navigator.locks.request !== 'function') {
      resultEl.textContent = 'Web Locks API が利用できません。';
      return;
    }
    try {
      const outcome = await navigator.locks.request(
        'my-memo-proto-session-lock',
        { mode: 'exclusive' },
        async () => {
          // 保持中に ifAvailable: true で再取得を試み、null（競合拒否）になることを確認
          const secondAttempt = await navigator.locks.request(
            'my-memo-proto-session-lock',
            { mode: 'exclusive', ifAvailable: true },
            (lock) => (lock ? 'acquired-unexpectedly' : 'rejected-as-expected')
          );
          const queryState = typeof navigator.locks.query === 'function'
            ? await navigator.locks.query()
            : null;
          return {
            secondAttempt,
            heldCount: queryState && Array.isArray(queryState.held) ? queryState.held.length : '不明'
          };
        }
      );

      if (outcome.secondAttempt === 'rejected-as-expected') {
        resultEl.textContent =
          '【Web Locks 排他動作テスト 合格】\n' +
          '・排他ロック保持中の二重取得 (ifAvailable: true): 想定どおり拒否されました。\n' +
          '・テスト中の保持ロック数: ' + outcome.heldCount + '\n' +
          '※複数タブ/2画面間の同時利用は実機上で別途確認してください。';
      } else {
        resultEl.textContent = '【Web Locks 排他動作テスト 不合格】排他保持中に二重取得が通ってしまいました。';
      }
    } catch (err) {
      resultEl.textContent = 'Web Locks テストエラー: ' + (err && err.message ? err.message : String(err));
    }
  }

  // ========== P9: Argon2id 実測 ==========
  function initP9() {
    renderKv($('p9-params'), [
      ['方式 / 版', 'Argon2id (v=19 / 0x13) — ローカル同梱 hash-wasm', true],
      ['パラメータ', 'メモリ ' + ARGON2_PARAMS.memorySize + ' KiB (64 MiB) / 反復 ' + ARGON2_PARAMS.iterations + ' / 並列度 ' + ARGON2_PARAMS.parallelism + ' / 出力 ' + ARGON2_PARAMS.hashLength + ' bytes', true],
      ['入力データ', '固定の架空パスワード + 固定16バイト架空salt（入力欄なし）', false],
      ['実行経路', '専用 Web Worker (argon2-worker.js) で直列実行', true],
      ['設計目標（第1.3節）', '連続5回の中央値 0.5〜1.5秒 (500〜1500ms) / 全試行最長 3秒以内 (3000ms)', false]
    ]);
  }

  function onP9RunBenchmark() {
    if (argon2Running) return;
    const btn = $('btn-p9-run');
    const badgeEl = $('p9-badge');
    const resultEl = $('p9-result');
    const tableWrap = $('p9-table-wrap');

    if (typeof Worker === 'undefined') {
      setBadge(badgeEl, 'ng', 'Worker非対応');
      resultEl.textContent = 'Web Worker がこの環境では利用できません。';
      return;
    }

    argon2Running = true;
    btn.disabled = true;
    clearEl(tableWrap);
    setBadge(badgeEl, 'info', '実測中...');
    resultEl.textContent = 'Argon2id 専用 Worker を起動しています...';

    if (argon2Worker) {
      argon2Worker.terminate();
      argon2Worker = null;
    }

    try {
      argon2Worker = new Worker('./argon2-worker.js');
    } catch (err) {
      argon2Running = false;
      btn.disabled = false;
      setBadge(badgeEl, 'ng', 'Worker起動失敗');
      resultEl.textContent = 'Worker 起動失敗: ' + (err && err.message ? err.message : String(err));
      return;
    }

    const logLines = [];

    argon2Worker.onmessage = (ev) => {
      const msg = ev.data;
      if (!msg) return;

      if (msg.type === 'PROGRESS') {
        resultEl.textContent =
          '実行中 (' + (msg.runIndex + 1) + ' / ' + msg.totalRuns + '): ' + msg.phase + ' ...\n' +
          logLines.join('\n');
        return;
      }

      if (msg.type === 'RUN_DONE') {
        const label = msg.runIndex === 0 ? '初回' : ('連続' + msg.runIndex + '回目');
        logLines.push('・' + label + ': ' + formatMs(msg.elapsedMs));
        return;
      }

      if (msg.type === 'DONE') {
        argon2Running = false;
        btn.disabled = false;

        const med = msg.medianConsecutiveMs;
        const maxMs = msg.maxAllMs;
        const medInRange = med >= 500 && med <= 1500;
        const maxInRange = maxMs <= 3000;
        const allOk = msg.allMatch && msg.outputLength === 32 && medInRange && maxInRange;

        const medJudge = med < 500
          ? '目標より軽い（500ms未満）'
          : med > 1500
            ? '目標より重い（1500ms超過）'
            : '目標範囲内（500〜1500ms）';
        const maxJudge = maxInRange
          ? '目標範囲内（3000ms以内）'
          : '目標超過（3000ms超過）';

        if (!msg.allMatch || msg.outputLength !== 32) {
          setBadge(badgeEl, 'ng', '一致検証失敗');
        } else if (allOk) {
          setBadge(badgeEl, 'ok', '目標範囲内');
        } else {
          setBadge(badgeEl, 'warn', '目標範囲外（要再評価）');
        }

        resultEl.textContent = [
          '【Argon2id 実測完了（初回＋連続5回）】',
          '・出力バイト長: ' + msg.outputLength + ' bytes（期待値 32 bytes）',
          '・導出結果の一致確認（全6回）: ' + (msg.allMatch ? 'true（全回一致）' : 'false（不一致あり）') + ' ※ハッシュ値自体は非表示',
          '・初回所要時間: ' + formatMs(msg.initialMs),
          '・連続5回の中央値: ' + formatMs(med) + ' → ' + medJudge,
          '・全6回の最長: ' + formatMs(maxMs) + ' → ' + maxJudge
        ].join('\n');

        // 各回テーブル描画
        const table = document.createElement('table');
        table.className = 'data-table';
        const thead = document.createElement('thead');
        const hr = document.createElement('tr');
        for (const h of ['試行', '所要時間 (ms)', '秒換算']) {
          const th = document.createElement('th');
          th.textContent = h;
          hr.appendChild(th);
        }
        thead.appendChild(hr);
        table.appendChild(thead);

        const tbody = document.createElement('tbody');
        const rows = [
          ['初回 (1回目)', msg.initialMs],
          ...msg.consecutiveMs.map((v, idx) => ['連続 ' + (idx + 1) + '回目', v]),
          ['連続5回 中央値', med],
          ['全6回 最長', maxMs]
        ];
        for (const [label, val] of rows) {
          const tr = document.createElement('tr');
          const td1 = document.createElement('td');
          td1.textContent = label;
          const td2 = document.createElement('td');
          td2.className = 'mono';
          td2.textContent = Number(val).toFixed(1) + ' ms';
          const td3 = document.createElement('td');
          td3.className = 'mono';
          td3.textContent = (Number(val) / 1000).toFixed(3) + ' s';
          tr.appendChild(td1);
          tr.appendChild(td2);
          tr.appendChild(td3);
          tbody.appendChild(tr);
        }
        table.appendChild(tbody);
        tableWrap.appendChild(table);

        // 計測完了後にWorkerを終了して作業メモリを解放
        argon2Worker.terminate();
        argon2Worker = null;
        return;
      }

      if (msg.type === 'ERROR') {
        argon2Running = false;
        btn.disabled = false;
        setBadge(badgeEl, 'ng', '実行エラー');
        resultEl.textContent = 'Argon2id 実測エラー: ' + msg.error;
        argon2Worker.terminate();
        argon2Worker = null;
      }
    };

    argon2Worker.onerror = (ev) => {
      argon2Running = false;
      btn.disabled = false;
      setBadge(badgeEl, 'ng', 'Workerエラー');
      resultEl.textContent = 'Worker エラー: ' + (ev && ev.message ? ev.message : '詳細不明');
      if (argon2Worker) {
        argon2Worker.terminate();
        argon2Worker = null;
      }
    };

    argon2Worker.postMessage({
      type: 'RUN_BENCHMARK',
      memorySize: ARGON2_PARAMS.memorySize,
      iterations: ARGON2_PARAMS.iterations,
      parallelism: ARGON2_PARAMS.parallelism,
      hashLength: ARGON2_PARAMS.hashLength,
      consecutiveRuns: ARGON2_PARAMS.consecutiveRuns
    });
  }

  // ========== P10: Cache Storage / IndexedDB 構造 & 平文非保存診断 ==========
  async function refreshP10Views() {
    const cacheView = $('p10-cache-view');
    const idbView = $('p10-idb-view');
    clearEl(cacheView);
    clearEl(idbView);

    // 1. Cache Storage
    if (!('caches' in window)) {
      cacheView.textContent = 'Cache Storage API は利用できません。';
    } else {
      try {
        const cacheNames = await caches.keys();
        if (cacheNames.length === 0) {
          cacheView.textContent = 'キャッシュは現在0件です（Service Worker 登録直後は再取得してください）。';
        } else {
          for (const cname of cacheNames) {
            const c = await caches.open(cname);
            const reqs = await c.keys();
            const heading = document.createElement('div');
            heading.textContent = '・キャッシュ名: ' + cname + '（' + reqs.length + '資産）';
            cacheView.appendChild(heading);

            const ul = document.createElement('ul');
            ul.className = 'asset-list';
            for (const r of reqs) {
              const li = document.createElement('li');
              const u = new URL(r.url);
              li.textContent = u.pathname;
              ul.appendChild(li);
            }
            cacheView.appendChild(ul);
          }
        }
      } catch (err) {
        cacheView.textContent = 'Cache Storage 取得エラー: ' + (err && err.message ? err.message : String(err));
      }
    }

    // 2. IndexedDB
    try {
      const summary = await idbGetStoreSummary();
      const lines = [
        '・試験用DB名: ' + summary.dbName + ' (schema v' + summary.dbVersion + ')',
        '・オブジェクトストア概要:'
      ];
      for (const s of summary.stores) {
        lines.push('  - ' + s.name + ': ' + s.count + ' 件');
      }
      if (typeof indexedDB.databases === 'function') {
        try {
          const allDbs = await indexedDB.databases();
          const names = allDbs.map((d) => (d.name || '(無名)') + '@v' + (d.version || '?'));
          lines.push('・同一originのDB一覧: ' + (names.length ? names.join(', ') : 'なし'));
        } catch (_) {
          // ignore
        }
      }
      idbView.textContent = lines.join('\n');
    } catch (err) {
      idbView.textContent = 'IndexedDB 概要取得エラー: ' + (err && err.message ? err.message : String(err));
    }
  }

  async function runP10PlaintextDiag() {
    const resultEl = $('p10-diag-result');
    const badgeEl = $('p10-badge');

    let keyBytes = null;
    let decryptedBytes = null;

    try {
      if (!window.crypto || !window.crypto.subtle) {
        throw new Error('Web Crypto Subtle API が利用できません。');
      }
      const markerBytes = new TextEncoder().encode(P10_DUMMY_MARKER);
      keyBytes = randomBytes(32);
      const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);

      // AES-256-GCM で暗号化して生バイト列（nonce || ciphertext || tag）を IndexedDB へ保存
      const nonce = randomBytes(12);
      const aad = new TextEncoder().encode('MM1/proto-p10');
      const ctBuf = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
        aesKey,
        markerBytes
      );
      const boxBytes = concatBytes(nonce, new Uint8Array(ctBuf));
      await idbPut(STORE_PLAINTEXT, 'encrypted-marker-box', boxBytes);

      // 別トランザクションで読み戻し
      const storedRaw = await idbGet(STORE_PLAINTEXT, 'encrypted-marker-box');
      const storedBytes = toUint8Array(storedRaw);
      if (!storedBytes) {
        throw new Error('保存した暗号化バイト列を読み戻せませんでした。');
      }

      // 保存バイト列に平文マーカーが含まれないことを検証
      const hasRawMarkerBytes = containsSubarray(storedBytes, markerBytes);
      const decodedLossy = new TextDecoder('utf-8', { fatal: false }).decode(storedBytes);
      const hasMarkerText = decodedLossy.includes(P10_DUMMY_MARKER);
      const plaintextAbsent = !hasRawMarkerBytes && !hasMarkerText;

      // 復号一致を検証
      decryptedBytes = await aesGcmUnwrap(aesKey, storedBytes, 'MM1/proto-p10');
      const decryptedText = new TextDecoder().decode(decryptedBytes);
      const decryptMatched = decryptedText === P10_DUMMY_MARKER;

      const passed = plaintextAbsent && decryptMatched;
      setBadge(badgeEl, passed ? 'ok' : 'ng', passed ? '診断合格' : '診断失敗');

      resultEl.textContent = [
        '【P10 IndexedDB 暗号化保存・平文非含有診断】',
        '・使用した架空マーカー長: ' + markerBytes.length + ' bytes',
        '・IndexedDB 保存バイト長 (nonce+暗号文+タグ): ' + storedBytes.length + ' bytes（期待値 ' + (12 + markerBytes.length + 16) + ' bytes）',
        '・保存バイト列への平文マーカー非含有: ' + (plaintextAbsent ? '合格（平文は含まれていません）' : '不合格（平文が検出されました）'),
        '・読み戻し復号の一致確認: ' + (decryptMatched ? '合格（復号結果が完全一致）' : '不合格（復号結果が不一致）')
      ].join('\n');

      await refreshP10Views();
    } catch (err) {
      setBadge(badgeEl, 'ng', '診断エラー');
      resultEl.textContent = 'P10 自己診断エラー: ' + (err && err.message ? err.message : String(err));
    } finally {
      zeroize(keyBytes);
      zeroize(decryptedBytes);
    }
  }

  // ========== 初期化 ==========
  function bindEvents() {
    $('btn-rerun-selftest').addEventListener('click', () => { runSelfTests(); });
    $('btn-p1-install').addEventListener('click', () => { onP1InstallClick(); });
    $('btn-p3-update').addEventListener('click', () => { onP3CheckUpdate(); });
    $('btn-p2p3-refresh').addEventListener('click', () => { refreshP2P3(); });
    $('btn-p4-register').addEventListener('click', () => { onP4Register(); });
    $('btn-p4-auth').addEventListener('click', () => { onP4Auth(); });
    $('btn-p5-envelope').addEventListener('click', () => { onP5EnvelopeTest(); });
    $('btn-p5-reopen').addEventListener('click', () => { onP5ReopenSaved(); });
    $('btn-p6-alt').addEventListener('click', () => { onP6AltInputTest(); });
    $('btn-p4-clear').addEventListener('click', () => { onP4Clear(); });
    $('btn-p7-persist').addEventListener('click', () => { onP7RequestPersist(); });
    $('btn-p7-refresh').addEventListener('click', () => { refreshP7(); });
    $('btn-p8-test').addEventListener('click', () => { onP8TestLocks(); });
    $('btn-p9-run').addEventListener('click', () => { onP9RunBenchmark(); });
    $('btn-p10-diag').addEventListener('click', () => { runP10PlaintextDiag(); });
    $('btn-p10-refresh').addEventListener('click', () => { refreshP10Views(); });

    window.addEventListener('online', () => {
      updateHeaderPills();
      renderDeviceInfo();
      refreshP2P3();
    });
    window.addEventListener('offline', () => {
      updateHeaderPills();
      renderDeviceInfo();
      refreshP2P3();
    });
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.addEventListener('controllerchange', () => {
        refreshP2P3('Service Worker の controller が切り替わりました。');
        refreshP10Views();
      });
    }
  }

  async function boot() {
    updateHeaderPills();
    renderDeviceInfo();
    bindEvents();
    initP8();
    initP9();

    await runSelfTests();
    await Promise.all([
      initP1(),
      refreshP2P3(),
      refreshP4StateUi(),
      refreshP7(),
      runP10PlaintextDiag()
    ]);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => { boot(); });
  } else {
    boot();
  }
})();
