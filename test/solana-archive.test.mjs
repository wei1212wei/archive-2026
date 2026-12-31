import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  MEMO_PROGRAM_ID,
  buildMemoPayload,
  buildSignedSolanaMemoTx,
  canonicalizeArchive,
  computeArchiveSha256,
  decodeBase58,
  encodeBase58,
  encodeCompactU16,
  extractMemoFromTransaction,
  generateEphemeralKeypair,
  parseMemoPayload,
  verifyArchiveAgainstMemo,
} from '../src/solana-archive.mjs';

test('Base58 encode/decode round-trip on official Solana Memo Program ID', () => {
  const bytes = decodeBase58(MEMO_PROGRAM_ID);
  assert.equal(bytes.length, 32);
  assert.equal(encodeBase58(bytes), MEMO_PROGRAM_ID);

  // Leading zero bytes preserve leading '1' characters
  const withZeros = new Uint8Array([0, 0, 1, 2, 255]);
  const encoded = encodeBase58(withZeros);
  assert.ok(encoded.startsWith('11'));
  assert.deepEqual(decodeBase58(encoded), withZeros);
});

test('compact-u16 shortvec encodes 1-byte, 2-byte, and 3-byte integers per Solana spec', () => {
  assert.deepEqual([...encodeCompactU16(0)], [0]);
  assert.deepEqual([...encodeCompactU16(1)], [1]);
  assert.deepEqual([...encodeCompactU16(127)], [127]);
  assert.deepEqual([...encodeCompactU16(128)], [0x80, 0x01]);
  assert.deepEqual([...encodeCompactU16(16384)], [0x80, 0x80, 0x01]);
});

test('canonicalizeArchive produces deterministic SHA-256 regardless of input repo order', () => {
  const m1 = {
    username: 'Wei1212Wei',
    year: 2026,
    repos: [
      { name: 'secret-redact-pipe', category: 'ai-infra', license: 'MIT' },
      { name: 'mcp-server-minimal-starter', category: 'ai-infra', license: 'MIT' },
    ],
  };
  const m2 = {
    username: 'wei1212wei',
    year: 2026,
    repos: [...m1.repos].reverse(),
  };
  assert.equal(canonicalizeArchive(m1), canonicalizeArchive(m2));
  const h1 = computeArchiveSha256(m1).hashHex;
  const h2 = computeArchiveSha256(m2).hashHex;
  assert.equal(h1, h2);
  assert.match(h1, /^[a-f0-9]{64}$/);
});

test('buildMemoPayload, parseMemoPayload & verifyArchiveAgainstMemo detect both matches and tampering', () => {
  const manifest = {
    username: 'wei1212wei',
    year: 2026,
    repos: [
      { name: 'mcp-server-minimal-starter', category: 'ai-infra', license: 'MIT' },
      { name: 'tw-year-end-calc', category: 'tw-tools', license: 'MIT' },
    ],
  };
  const { hashHex } = computeArchiveSha256(manifest);
  const memo = buildMemoPayload(manifest.username, manifest.repos.length, hashHex, 2026);
  const parsed = parseMemoPayload(memo);
  assert.equal(parsed.username, 'wei1212wei');
  assert.equal(parsed.repoCount, 2);
  assert.equal(parsed.hashHex, hashHex);

  const ok = verifyArchiveAgainstMemo(manifest, memo);
  assert.equal(ok.valid, true);

  // Tamper with repo list -> must fail verification
  const tampered = { ...manifest, repos: [...manifest.repos, { name: 'fake-repo', category: 'x', license: 'MIT' }] };
  const bad = verifyArchiveAgainstMemo(tampered, memo);
  assert.equal(bad.valid, false);
});

test('buildSignedSolanaMemoTx produces valid Ed25519 signature & Solana Legacy wire bytes', () => {
  const kp = generateEphemeralKeypair();
  assert.equal(kp.publicKeyBytes.length, 32);
  const fakeBlockhash = encodeBase58(crypto.randomBytes(32));
  const memoText = buildMemoPayload('wei1212wei', 41, 'a'.repeat(64), 2026);

  const tx = buildSignedSolanaMemoTx({
    privateKey: kp.privateKey,
    publicKeyBytes: kp.publicKeyBytes,
    recentBlockhash: fakeBlockhash,
    memoText,
  });

  const sigBytes = decodeBase58(tx.signature);
  assert.equal(sigBytes.length, 64);
  // First byte = 1 signature, next 64 bytes = signature, remainder = message
  assert.equal(tx.rawTx[0], 1);
  assert.deepEqual(tx.rawTx.subarray(1, 65), sigBytes);
  assert.deepEqual(tx.rawTx.subarray(65), tx.messageBytes);

  // Cryptographically verify Ed25519 signature over the serialized Solana message
  const verified = crypto.verify(null, Buffer.from(tx.messageBytes), kp.publicKey, Buffer.from(sigBytes));
  assert.equal(verified, true);
});

test('extractMemoFromTransaction extracts parsed spl-memo and fallback log messages', () => {
  const expected = buildMemoPayload('wei1212wei', 41, 'b'.repeat(64), 2026);
  const parsedTx = {
    transaction: {
      message: {
        instructions: [{ program: 'spl-memo', programId: MEMO_PROGRAM_ID, parsed: expected }],
      },
    },
  };
  assert.equal(extractMemoFromTransaction(parsedTx), expected);

  const logFallbackTx = {
    transaction: { message: { instructions: [] } },
    meta: { logMessages: [`Program log: Memo (len ${expected.length}): "${expected}"`] },
  };
  assert.equal(extractMemoFromTransaction(logFallbackTx), expected);
});
