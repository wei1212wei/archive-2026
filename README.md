# archive-2026 — 2026 Builder Archive & Solana Proof-of-Ship Time Capsule

> Zero-dependency (`0` npm packages) interactive 2026 GitHub Builder Archive + pure Node/Browser **Solana Memo v2** cryptographic time-capsule toolkit. Built for the **DEV New Year Challenge (Build Your 2026 Archive · Best Use of Solana)**.

- **Live Demo**: https://wei1212wei.github.io/archive-2026/
- **License**: MIT (100% client-side, zero uploads, zero external dependencies)

## What It Does

1. **Interactive 2026 Builder Archive (`index.html`)**:
   - Explores all **41 public MIT repositories** shipped in 2026 (30 client-side web tools + 11 zero-dependency Node.js AI agent/MCP starters) with instant category filtering, search, distribution chart, and A4 print-to-PDF time capsule export.
   - **Works for ANY GitHub user**: Enter any GitHub handle to pull public repos live via the GitHub API and generate your own canonical `archive-2026.v1` SHA-256 fingerprint.
2. **Zero-Dependency Solana Memo v2 Engine (`src/solana-archive.mjs`)**:
   - Implements Solana **Base58** encoding/decoding, **compact-u16 (shortvec)** serialization, deterministic archive SHA-256 canonicalization, **Ed25519** Solana Legacy Memo transaction construction (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`), and live Solana JSON-RPC verification (`getEpochInfo`, `getLatestBlockhash`, `getTransaction`) using only built-in `node:crypto` and `fetch`.
3. **CLI Hash & On-Chain Verifier (`src/cli.mjs`)**:
   ```bash
   # Compute deterministic SHA-256 fingerprint and Solana Memo v2 payload
   node src/cli.mjs hash archive-manifest.json

   # Verify an on-chain Solana Devnet/Mainnet Memo transaction against a manifest
   node src/cli.mjs verify archive-manifest.json &lt;TX_SIGNATURE> devnet
   ```

## Run Unit Tests (0 npm dependencies)

```bash
node --test test/solana-archive.test.mjs
```

Tests verify:
- Base58 round-trip against the official Solana Memo v2 Program ID
- Solana `compact-u16` shortvec wire encoding
- Order-independent canonical archive SHA-256 hashing
- Memo payload parsing and cryptographic tamper detection
- Pure `node:crypto` Ed25519 signing and Solana Legacy Transaction wire-format verification
- Solana `jsonParsed` `spl-memo` & log fallback extraction
