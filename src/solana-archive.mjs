import crypto from 'node:crypto';

export const MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
export const SOLANA_RPC = {
  devnet: 'https://api.devnet.solana.com',
  mainnet: 'https://api.mainnet-beta.solana.com',
};

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map([...BASE58_ALPHABET].map((ch, idx) => [ch, idx]));

/** Encode Uint8Array into Bitcoin/Solana Base58 string. */
export function encodeBase58(bytes) {
  const input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (input.length === 0) return '';
  let zeros = 0;
  while (zeros < input.length && input[zeros] === 0) zeros++;

  const digits = [0];
  for (let i = zeros; i < input.length; i++) {
    let carry = input[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) {
    out += BASE58_ALPHABET[digits[i]];
  }
  return out;
}

/** Decode Base58 string into Uint8Array. */
export function decodeBase58(str) {
  if (typeof str !== 'string' || str.length === 0) {
    throw new Error('Base58 input must be a non-empty string');
  }
  let zeros = 0;
  while (zeros < str.length && str[zeros] === '1') zeros++;

  const bytes = [0];
  for (let i = zeros; i < str.length; i++) {
    const val = BASE58_MAP.get(str[i]);
    if (val === undefined) throw new Error(`Invalid Base58 character: ${str[i]}`);
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  while (bytes.length > 1 && bytes[bytes.length - 1] === 0) bytes.pop();
  const nonZeroPart = bytes.length === 1 && bytes[0] === 0 && zeros === str.length ? [] : bytes.reverse();
  const out = new Uint8Array(zeros + nonZeroPart.length);
  out.set(nonZeroPart, zeros);
  return out;
}

/** Encode non-negative integer using Solana compact-u16 (shortvec) wire format. */
export function encodeCompactU16(value) {
  if (!Number.isInteger(value) || value < 0 || value > 65535) {
    throw new RangeError('compact-u16 value must be an integer in [0, 65535]');
  }
  const out = [];
  let rem = value;
  for (;;) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      out.push(elem);
      break;
    }
    elem |= 0x80;
    out.push(elem);
  }
  return new Uint8Array(out);
}

/**
 * Normalize a 2026 Builder Archive manifest deterministically and compute its SHA-256 fingerprint.
 * Sorting repo names guarantees identical hashes across browser & CLI regardless of API page order.
 */
export function canonicalizeArchive(manifest) {
  const user = String(manifest.username || '').trim().toLowerCase();
  const year = Number(manifest.year || 2026);
  const repos = [...(manifest.repos || [])]
    .map((r) => ({
      name: String(r.name || '').trim(),
      category: String(r.category || 'general').trim(),
      license: String(r.license || 'MIT').trim(),
    }))
    .filter((r) => r.name.length > 0)
    .sort((a, b) => a.name.localeCompare(b.name));

  return JSON.stringify({
    schema: 'archive-2026.v1',
    username: user,
    year,
    repoCount: repos.length,
    repos,
  });
}

export function computeArchiveSha256(manifest) {
  const canonical = canonicalizeArchive(manifest);
  const hashHex = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  return { canonical, hashHex };
}

/** Build the compact human+machine-readable Solana Memo string (under 128 bytes). */
export function buildMemoPayload(username, repoCount, hashHex, year = 2026) {
  const cleanUser = String(username || '').trim().toLowerCase();
  return `ARCHIVE-${year}|gh:${cleanUser}|repos:${repoCount}|sha256:${hashHex}`;
}

/** Parse a Solana Memo Archive Proof string back into structured fields. */
export function parseMemoPayload(memoText) {
  const m = /^ARCHIVE-(\d{4})\|gh:([a-z0-9-]+)\|repos:(\d+)\|sha256:([a-f0-9]{64})$/i.exec(String(memoText || '').trim());
  if (!m) return null;
  return {
    year: Number(m[1]),
    username: m[2].toLowerCase(),
    repoCount: Number(m[3]),
    hashHex: m[4].toLowerCase(),
  };
}

/** Compare an on-chain Solana memo payload against a locally recomputed archive manifest. */
export function verifyArchiveAgainstMemo(manifest, memoText) {
  const parsed = parseMemoPayload(memoText);
  const { hashHex } = computeArchiveSha256(manifest);
  if (!parsed) {
    return { valid: false, reason: 'Memo text does not match ARCHIVE-YYYY proof format', expectedHash: hashHex, onChainHash: null };
  }
  const match = parsed.hashHex === hashHex && parsed.username === String(manifest.username || '').trim().toLowerCase();
  return {
    valid: match,
    reason: match ? 'Exact SHA-256 cryptographic match with on-chain Solana Memo' : 'SHA-256 digest mismatch (archive modified since sealing)',
    expectedHash: hashHex,
    onChainHash: parsed.hashHex,
    parsed,
  };
}

/** Concatenate multiple Uint8Arrays into one contiguous buffer. */
function concatBytes(parts) {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/**
 * Construct and Ed25519-sign a spec-compliant Solana Legacy Transaction invoking the Memo v2 Program.
 * Zero external packages — relies strictly on Node's built-in node:crypto Ed25519 implementation.
 */
export function buildSignedSolanaMemoTx({ privateKey, publicKeyBytes, recentBlockhash, memoText }) {
  if (!(publicKeyBytes instanceof Uint8Array) || publicKeyBytes.length !== 32) {
    throw new Error('publicKeyBytes must be a 32-byte Ed25519 public key');
  }
  const memoProgramBytes = decodeBase58(MEMO_PROGRAM_ID);
  const blockhashBytes = decodeBase58(recentBlockhash);
  if (blockhashBytes.length !== 32) throw new Error('recentBlockhash must decode to 32 bytes');

  const memoBytes = new TextEncoder().encode(memoText);
  if (memoBytes.length === 0 || memoBytes.length > 566) {
    throw new RangeError('Memo text must be 1–566 UTF-8 bytes');
  }

  // Message Header: [numRequiredSignatures=1, numReadonlySigned=0, numReadonlyUnsigned=1]
  const header = new Uint8Array([1, 0, 1]);
  // Account keys: [0: feePayer/signer, 1: MemoSq4... (readonly unsigned)]
  const accountKeys = concatBytes([encodeCompactU16(2), publicKeyBytes, memoProgramBytes]);
  // Instruction: programIdIndex=1, accountIndices=[0], data=memoBytes
  const instruction = concatBytes([
    new Uint8Array([1]),
    encodeCompactU16(1),
    new Uint8Array([0]),
    encodeCompactU16(memoBytes.length),
    memoBytes,
  ]);
  const instructions = concatBytes([encodeCompactU16(1), instruction]);
  const messageBytes = concatBytes([header, accountKeys, blockhashBytes, instructions]);

  const sigBuf = crypto.sign(null, Buffer.from(messageBytes), privateKey);
  const signatureBytes = new Uint8Array(sigBuf);
  if (signatureBytes.length !== 64) throw new Error('Unexpected Ed25519 signature length');

  const rawTx = concatBytes([encodeCompactU16(1), signatureBytes, messageBytes]);
  return {
    signature: encodeBase58(signatureBytes),
    rawTx,
    rawTxBase64: Buffer.from(rawTx).toString('base64'),
    messageBytes,
    memoBytes,
  };
}

/** Generate an ephemeral Ed25519 keypair (never persisted; for Devnet proof demonstrations). */
export function generateEphemeralKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  // SPKI DER for Ed25519 is 44 bytes: 12-byte ASN.1 prefix + 32-byte raw public key
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const publicKeyBytes = new Uint8Array(spki.subarray(spki.length - 32));
  return {
    publicKey,
    privateKey,
    publicKeyBytes,
    address: encodeBase58(publicKeyBytes),
  };
}

/** Perform a Solana JSON-RPC call using native fetch(). */
export async function solanaRpc(cluster, method, params = []) {
  const endpoint = SOLANA_RPC[cluster] || cluster;
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`Solana RPC HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(`Solana RPC Error (${data.error.code}): ${data.error.message}`);
  return data.result;
}

/** Extract Memo text from a Solana getTransaction (jsonParsed) response. */
export function extractMemoFromTransaction(txResult) {
  if (!txResult) return null;
  const ixs = txResult.transaction?.message?.instructions || [];
  for (const ix of ixs) {
    if (ix.program === 'spl-memo' || ix.programId === MEMO_PROGRAM_ID) {
      if (typeof ix.parsed === 'string') return ix.parsed;
      if (typeof ix.data === 'string') {
        try {
          return new TextDecoder().decode(decodeBase58(ix.data));
        } catch {
          return ix.data;
        }
      }
    }
  }
  const logs = txResult.meta?.logMessages || [];
  for (const line of logs) {
    const m = /Program log: Memo \(len \d+\): "(.+)"$/.exec(line);
    if (m) return m[1];
  }
  return null;
}
