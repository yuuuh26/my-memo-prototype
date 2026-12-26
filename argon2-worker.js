/* My Memo 空アプリ試験 Prototype — Argon2id 専用 Worker
 * 設計パラメータ（第1.3節）に基づき、1件ずつ直列に導出を計測する。
 * 導出されたハッシュのバイト列そのものはメインスレッドへ返さず、一致真偽と所要時間のみ返す。
 */

'use strict';

importScripts('./vendor/hash-wasm-argon2.umd.min.js');

const FIXED_DUMMY_PASSWORD = new TextEncoder().encode(
  'my-memo-prototype-dummy-passphrase-not-secret-v1'
);

// 固定16バイトの架空salt ("MyMemoProtoSalt1")
const FIXED_DUMMY_SALT = new Uint8Array([
  0x4d, 0x79, 0x4d, 0x65, 0x6d, 0x6f, 0x50, 0x72,
  0x6f, 0x74, 0x6f, 0x53, 0x61, 0x6c, 0x74, 0x31
]);

let busy = false;

function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function medianOf(nums) {
  const sorted = nums.slice().sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

self.addEventListener('message', async (event) => {
  const msg = event.data;
  if (!msg || msg.type !== 'RUN_BENCHMARK') return;

  if (busy) {
    self.postMessage({ type: 'ERROR', error: 'Workerは現在ほかのArgon2id処理を実行中です。' });
    return;
  }

  if (!self.hashwasm || typeof self.hashwasm.argon2id !== 'function') {
    self.postMessage({ type: 'ERROR', error: 'ローカル同梱の hash-wasm (argon2id) を読み込めませんでした。' });
    return;
  }

  busy = true;
  const memorySize = Number(msg.memorySize) || 65536;
  const iterations = Number(msg.iterations) || 3;
  const parallelism = Number(msg.parallelism) || 1;
  const hashLength = Number(msg.hashLength) || 32;
  const consecutiveRuns = Number(msg.consecutiveRuns) || 5;
  const totalRuns = 1 + consecutiveRuns;

  let baseline = null;
  let allMatch = true;
  let observedLength = 0;
  const times = [];

  try {
    for (let i = 0; i < totalRuns; i++) {
      self.postMessage({
        type: 'PROGRESS',
        runIndex: i,
        totalRuns,
        phase: i === 0 ? '初回（ウォームアップ兼1回目）' : ('連続 ' + i + ' / ' + consecutiveRuns)
      });

      const t0 = performance.now();
      const out = await self.hashwasm.argon2id({
        password: FIXED_DUMMY_PASSWORD,
        salt: FIXED_DUMMY_SALT,
        parallelism,
        iterations,
        memorySize,
        hashLength,
        outputType: 'binary'
      });
      const elapsedMs = performance.now() - t0;
      times.push(elapsedMs);

      if (!(out instanceof Uint8Array)) {
        throw new Error('Argon2id出力がUint8Arrayではありません。');
      }
      observedLength = out.length;

      if (i === 0) {
        baseline = new Uint8Array(out);
      } else if (!constantTimeEqual(baseline, out)) {
        allMatch = false;
      }

      // 出力バイト列を直ちにゼロ上書き（値自体は返却もログ出力もしない）
      out.fill(0);

      self.postMessage({
        type: 'RUN_DONE',
        runIndex: i,
        totalRuns,
        elapsedMs
      });
    }

    const initialMs = times[0];
    const consecutiveMs = times.slice(1);
    const medianConsecutiveMs = medianOf(consecutiveMs);
    const maxAllMs = Math.max(...times);

    self.postMessage({
      type: 'DONE',
      params: { memorySize, iterations, parallelism, hashLength },
      initialMs,
      consecutiveMs,
      allMs: times,
      medianConsecutiveMs,
      maxAllMs,
      outputLength: observedLength,
      allMatch
    });
  } catch (err) {
    self.postMessage({
      type: 'ERROR',
      error: err && err.message ? err.message : String(err)
    });
  } finally {
    if (baseline) {
      baseline.fill(0);
      baseline = null;
    }
    busy = false;
  }
});
