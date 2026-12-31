#!/usr/bin/env node
import fs from 'node:fs';
import {
  buildMemoPayload,
  computeArchiveSha256,
  extractMemoFromTransaction,
  solanaRpc,
  verifyArchiveAgainstMemo,
} from './solana-archive.mjs';

function usage() {
  console.log(`archive-2026 CLI (zero dependencies)

Commands:
  node src/cli.mjs hash <manifest.json>
      Compute the canonical SHA-256 fingerprint & Solana Memo string.

  node src/cli.mjs verify <manifest.json> <txSignature> [devnet|mainnet]
      Fetch a Solana Memo transaction via JSON-RPC and verify the manifest hash.
`);
}

async function main() {
  const [, , cmd, manifestPath, txSig, cluster = 'devnet'] = process.argv;
  if (!cmd || cmd === '--help' || cmd === '-h') {
    usage();
    return;
  }
  if (!manifestPath || !fs.existsSync(manifestPath)) {
    console.error('Error: manifest JSON path is required and must exist.');
    process.exitCode = 1;
    return;
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const { hashHex } = computeArchiveSha256(manifest);
  const memo = buildMemoPayload(manifest.username, (manifest.repos || []).length, hashHex, manifest.year || 2026);

  if (cmd === 'hash') {
    console.log(JSON.stringify({ username: manifest.username, repoCount: (manifest.repos || []).length, sha256: hashHex, memo }, null, 2));
    return;
  }

  if (cmd === 'verify') {
    if (!txSig) {
      console.error('Error: txSignature is required for verify.');
      process.exitCode = 1;
      return;
    }
    const tx = await solanaRpc(cluster, 'getTransaction', [txSig, { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0 }]);
    const onChainMemo = extractMemoFromTransaction(tx);
    const result = verifyArchiveAgainstMemo(manifest, onChainMemo);
    console.log(JSON.stringify({ cluster, txSig, slot: tx?.slot ?? null, blockTime: tx?.blockTime ?? null, onChainMemo, ...result }, null, 2));
    if (!result.valid) process.exitCode = 2;
    return;
  }

  usage();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error('Fatal:', err.message);
  process.exitCode = 1;
});
