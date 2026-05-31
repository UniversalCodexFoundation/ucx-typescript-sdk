English | [中文](README.md)

# @unicodex/ucx

Read-only TypeScript SDK for reading **Unicodex UCX** novel container format:

- **Parse** -- ZIP container, mimetype validation, `codex.json` / `struct.json` / `MANIFEST.MF`.
- **Integrity** -- BLAKE3 + Base64 verification for each manifest entry.
- **Verify** -- Ed25519 dual-layer signatures (Layer 1 JAR-style SF/EC + Layer 2 APK-v2-style signing block).
- **Decrypt** -- UCXE containers: direct key mode + passphrase mode (Argon2id / PBKDF2), algorithms AES-256-GCM / AES-256-CBC+HMAC / ChaCha20-Poly1305.

> This SDK does **not** implement write / sign / encrypt -- it only provides reading, verification, and decryption on the reader side.
> The implementation strictly aligns with [`sdk/UCX-FORMAT.md`](../UCX-FORMAT.md) (byte-level specification) and [`sdk/SDK-API.md`](../SDK-API.md) (unified API contract).

## Installation

```bash
npm install @unicodex/ucx
```

Runtime dependencies (all pure JS, no native modules, runs on Node >=18 and modern browsers):

- [`fflate`](https://github.com/101arrowz/fflate) -- ZIP decompression
- [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) -- BLAKE3 / Argon2id / PBKDF2 / HMAC-SHA256 / SHA-256
- [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) -- AES-GCM / AES-CBC / ChaCha20-Poly1305
- [`@noble/curves`](https://github.com/paulmillr/noble-curves) -- Ed25519

X.509 certificate parsing (only needs to extract Ed25519 SPKI public key and validity period) is handled by a built-in minimal DER parser, **no additional dependencies**.

## Build

```bash
npm install
npm run build      # tsup -> dist/: ESM(index.js) + CommonJS(index.cjs) + types(.d.ts / .d.cts)
npm run typecheck  # tsc --noEmit strict type checking
npm test           # vitest run, runs T1-T10 conformance tests
```

The output is **dual-format**: `import` resolves to `dist/index.js` (ESM), `require` resolves to `dist/index.cjs` (CommonJS).
Pure JS crypto/ZIP dependencies (`@noble/*` v2 is ESM-only) are **bundled inline** into the output, so both module systems work out of the box with self-contained artifacts.

## Usage

```ts
import {
  openBytes,
  open,
  isUcxe,
  decryptWithKey,
  decryptWithPassphrase,
  capabilities,
  SignatureStatus,
} from "@unicodex/ucx";

// 1) Open an archive (use openBytes in browsers, or await open(path) in Node)
const archive = openBytes(myUcxBytes);          // Uint8Array
// const archive = await open("./novel.ucx");   // Node only

// 2) Metadata and table of contents
console.log(archive.codex.title.main);          // "Sample Novel"
console.log(archive.codex.creators[0].name);    // "UCX Team"
for (const ch of archive.chapters()) {
  console.log(ch.title, ch.path);               // "Chapter 1" "content/chapter-001.md"
}

// 3) Read chapter text
const text = archive.readChapterText("chapter-001.md");

// 4) Integrity check (BLAKE3 vs MANIFEST)
const integ = archive.verifyIntegrity();
console.log(integ.valid);                        // true

// 5) Signature verification (dual-layer Ed25519)
const sig = archive.verifySignatures();
if (sig.status === SignatureStatus.VERIFIED) {
  console.log("signer:", sig.signers[0].signerId, sig.signers[0].fingerprint);
}

// 6) Decrypt UCXE chapters
if (isUcxe(archive.readChapter("secret.md"))) {
  // Direct key (32 bytes)
  const pt1 = decryptWithKey(archive.readChapter("secret.md"), key32);
  // Or passphrase (auto NFC normalization -> KDF)
  const pt2 = decryptWithPassphrase(archive.readChapter("secret.md"), "my passphrase");
  // Convenience method
  const pt3 = archive.readChapterDecryptedWithPassphrase("secret.md", "my passphrase");
}
```

### Using from JavaScript (ESM and CommonJS)

This package publishes **both** ESM and CommonJS dual artifacts, each with its own set of `.d.ts` type declarations --
so **no separate JS version is needed**: this TypeScript SDK can be used directly by any JS project, and you get compile-time type hints in JS as well
(editor IntelliSense / `// @ts-check` / JSDoc).

```js
// ESM (package.json "type":"module", or .mjs files)
import { openBytes, capabilities } from "@unicodex/ucx";

// CommonJS (traditional Node require, or .cjs files)
const { openBytes, capabilities } = require("@unicodex/ucx");
```

To get type hints in a JS project, add `// @ts-check` at the top of the file (works with editors or `tsc --checkJs`):

```js
// @ts-check
const { openBytes } = require("@unicodex/ucx");
const archive = openBytes(bytes);
archive.codex.title.main; // <- has autocompletion and type checking
```

The `exports` map declares `types` for both `import` and `require`, so `node16` / `nodenext` / `bundler`
module resolution strategies all correctly resolve to the corresponding `.d.ts` / `.d.cts`.

### Error Model

All errors extend `UcxError`, categorized as follows:

| Class | Trigger |
|-------|---------|
| `InvalidFormatError` | Not a ZIP, mimetype mismatch, UCX MAJOR>1, UCXE magic/version invalid |
| `NotFoundError` | Requested entry / chapter does not exist |
| `ParseError` | JSON / MANIFEST parsing failed |
| `UnsupportedError` | Capability not implemented by this SDK |
| `DecryptionError` | **Any** decryption failure (opaque, uniform message, prevents oracle attacks) |
| `IoError` | File I/O failure |

```ts
import { DecryptionError } from "@unicodex/ucx";
try {
  decryptWithKey(ucxe, wrongKey);
} catch (e) {
  if (e instanceof DecryptionError) { /* does not expose specific reason */ }
}
```

## Capabilities Matrix

`capabilities()` returns:

```jsonc
{
  "parse": true,              // L1 parsing
  "integrity": true,         // BLAKE3 integrity
  "verifySignatures": true,  // L2 Ed25519 dual-layer signature verification
  "decryptDirectKey": true,  // L3 direct key decryption
  "decryptPassphrase": true, // L3 passphrase decryption
  "algorithms": ["AES-256-GCM", "AES-256-CBC", "ChaCha20-Poly1305"],
  "kdfs": ["argon2id", "pbkdf2"]
}
```

This SDK reaches **Level 3 (full-featured read-only reader)**.

| Capability | Status | Description |
|------------|--------|-------------|
| ZIP parsing / mimetype validation | OK | offset-0 `PK\x03\x04` check, mimetype must be the first entry |
| MANIFEST / codex / struct parsing | OK | Lenient deserialization, unknown fields ignored |
| BLAKE3 integrity | OK | Base64-standard(padded) comparison |
| Layer 1 signature verification (SF/EC) | OK | Ed25519, cert PEM cross-validation, validity period check |
| Layer 2 signature verification (signing block) | OK | Chunked BLAKE3 (chunk prefix 0xA5 / top prefix 0x5A) + EOCD backfill |
| AES-256-GCM decryption | OK | Direct key + passphrase |
| ChaCha20-Poly1305 decryption | OK | Direct key + passphrase |
| AES-256-CBC+HMAC decryption | OK | Passphrase mode only (rejected under direct key per spec); verify HMAC before decrypt |
| Chunked large file (>64 MiB) decryption | OK | AEAD sub-nonce = `base[0..8] || u32_be(idx)` |
| Argon2id / PBKDF2-HMAC-SHA256 | OK | Passphrase NFC-normalized first; parameter boundary validation |

## Conformance Tests

`test/conformance.test.ts` implements T1-T10 from SDK-API.md section 8, with assertions from `testdata/expected.json`:

| ID | Content | Result |
|----|---------|--------|
| T1 | `codex` fields | OK |
| T2 | `chapters()` | OK |
| T3 | `readChapterText` | OK |
| T4 | `verifyIntegrity` (Base64 digest) | OK |
| T5 | `verifySignatures` (dual-layer VERIFIED, fingerprint) | OK |
| T6 | Unsigned archive -> UNSIGNED | OK |
| T7 | AES-256-GCM direct key decryption | OK |
| T8 | ChaCha20-Poly1305 direct key decryption | OK |
| T9 | Argon2id passphrase decryption | OK |
| T10 | Tampered ciphertext / header -> DecryptionError | OK |

`testdata/` is a local copy of `sdk/testdata/`, making this SDK self-contained and independently open-sourceable.

## Limitations

- **Read-only only**: Does not implement write / sign / encrypt (per task scope).
- **Signature algorithm**: Only implements Ed25519 + BLAKE3 (algorithm ID `0x0001`), consistent with the reference implementation; RSA/ECDSA not implemented (reference implementation also does not implement them).
- **X.509**: Only parses Ed25519 SPKI (OID `1.3.101.112`) certificate public keys and validity periods; does **not** perform CA chain / path validation (consistent with the reference verifier -- certificates are treated as self-signed, directly trusting the embedded public key; trust policy is delegated to the application layer). Non-Ed25519 certificates throw `ParseError`.
- **Chunked decryption**: Implemented per specification (AEAD sub-nonce concatenation scheme, 1 MiB chunks), but test fixtures in this repository are all small files that do not trigger the chunked path; chunked logic has been code-reviewed but is not end-to-end covered by fixtures.
- **`open(path)`** is only available in Node runtime (dynamic `import('node:fs')`); for browsers use `openBytes(bytes)`.
- **Large integers**: Fields like `Size` / `ctLen` are represented as JS `number`; actual UCX values are well below 2^53, which is safe.

## Versioning

This SDK uses `X.Y.Z` versioning (see project ADR-012):
- **`X.Y`** (first two digits) = the supported **UCX standard version** (major.minor). **Same first two digits => supports the same UCX standard with identical public API**.
- **`Z`** (last digit) = this SDK's own patch number (bug fixes, no public API changes).

Current version **0.4.0** corresponds to UCX standard **0.4.x**. When the UCX standard upgrades to the next minor (e.g. 0.5), a new SDK line (0.5.x) will be created,
while the old standard line (0.4.x) **continues to receive patches and is not deprecated** (similar to how Python maintains multiple version series in parallel).

## License

MIT -- see [LICENSE](./LICENSE).
