// SPDX-License-Identifier: MIT OR Apache-2.0
//
// conformance.test.ts —— SDK-API.md §8 一致性测试 T1–T10。
//
// 断言全部来自 testdata/expected.json（各 SDK 自带副本），夹具来自 testdata/。
// 直接从 src/ 导入（vitest 走 esbuild，无需先 tsc）。

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  UcxArchive,
  openBytes,
  isUcxe,
  decryptWithKey,
  decryptWithPassphrase,
  capabilities,
  SignatureStatus,
  DecryptionError,
} from "../src/index.js";
import { fromBase64 } from "../src/util.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DATA = join(__dirname, "..", "testdata");

/** 读取夹具文件为 Uint8Array。 */
function fixture(name: string): Uint8Array {
  const buf = readFileSync(join(DATA, name));
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

/** 加载 expected.json。 */
const expected = JSON.parse(
  readFileSync(join(DATA, "expected.json"), "utf8"),
) as any;

const PLAINTEXT = "The quick brown fox jumps over the lazy dog.\n";
const KEY = fromBase64(expected.decryption.direct_key_base64);

describe("Unicodex UCX TypeScript SDK — conformance T1–T10", () => {
  it("T1: open(sample.ucx).codex", () => {
    const a = openBytes(fixture("sample.ucx"));
    expect(a.codex.ucxId).toBe("urn:ucx:fe944340-2d18-4346-ba19-f291e7b00604");
    expect(a.codex.title.main).toBe("Sample Novel");
    expect(a.codex.creators[0].name).toBe("UCX Team");
    expect(a.codex.creators[0].role).toBe("author");
    expect(a.codex.language).toBe("en");
  });

  it("T2: chapters()", () => {
    const a = openBytes(fixture("sample.ucx"));
    expect(a.chapters()).toEqual([
      { title: "第一章", file: "chapter-001.md", path: "content/chapter-001.md" },
    ]);
  });

  it("T3: readChapterText(chapter-001.md)", () => {
    const a = openBytes(fixture("sample.ucx"));
    expect(a.readChapterText("chapter-001.md")).toBe(
      "# Chapter One\n\nThe quick brown fox jumps over the lazy dog.\n",
    );
  });

  it("T4: verifyIntegrity(sample.ucx)", () => {
    const a = openBytes(fixture("sample.ucx"));
    const r = a.verifyIntegrity();
    expect(r.valid).toBe(true);
    expect(r.entries.length).toBe(3);
    for (const e of r.entries) expect(e.valid).toBe(true);
    // digest 用 Base64 比对（与 expected.json 一致）。
    const byName = Object.fromEntries(r.entries.map((e) => [e.name, e.actual]));
    for (const me of expected.archive.manifest_entries) {
      expect(byName[me.name]).toBe(me.blake3_base64);
    }
  });

  it("T5: verifySignatures(sample-signed.ucx)", () => {
    const a = openBytes(fixture("sample-signed.ucx"));
    const r = a.verifySignatures();
    expect(r.status).toBe(SignatureStatus.VERIFIED);
    expect(r.layer1Valid).toBe(true);
    expect(r.layer2Valid).toBe(true);
    expect(r.signers[0].signerId).toBe("AUTHOR");
    expect(r.signers[0].subjectCn).toBe("UCX Sample Signer");
    expect(r.signers[0].fingerprint).toBe(
      "c7eda2f7b775e395c583c220ff171a7b22c1c0ce3c887b9a3db3d74c944219d0",
    );
    expect(r.signers[0].layer1Valid).toBe(true);
    expect(r.signers[0].layer2Valid).toBe(true);
    expect(r.signers[0].certType).toBe("self-signed");
  });

  it("T6: verifySignatures(sample.ucx) -> UNSIGNED", () => {
    const a = openBytes(fixture("sample.ucx"));
    const r = a.verifySignatures();
    expect(r.status).toBe(SignatureStatus.UNSIGNED);
    expect(r.layer1Present).toBe(false);
    expect(r.layer2Present).toBe(false);
  });

  it("T7: decryptWithKey(plain-aesgcm.ucxe, KEY)", () => {
    const pt = decryptWithKey(fixture("plain-aesgcm.ucxe"), KEY);
    expect(new TextDecoder().decode(pt)).toBe(PLAINTEXT);
  });

  it("T8: decryptWithKey(plain-chacha.ucxe, KEY)", () => {
    const pt = decryptWithKey(fixture("plain-chacha.ucxe"), KEY);
    expect(new TextDecoder().decode(pt)).toBe(PLAINTEXT);
  });

  it("T9: decryptWithPassphrase(plain-pass.ucxe, 'sdktest-passphrase')", () => {
    const pt = decryptWithPassphrase(fixture("plain-pass.ucxe"), "sdktest-passphrase");
    expect(new TextDecoder().decode(pt)).toBe(PLAINTEXT);
  });

  it("T10: decryptWithKey(tampered, KEY) -> DecryptionError", () => {
    const data = fixture("plain-aesgcm.ucxe");
    // 翻转最后一个密文/tag 字节。
    const tampered = data.slice();
    tampered[tampered.length - 1] ^= 0xff;
    expect(() => decryptWithKey(tampered, KEY)).toThrow(DecryptionError);

    // 也翻转头部一个 reserved/字段字节（flags），应破坏 AAD 认证。
    const tampered2 = data.slice();
    tampered2[7] ^= 0x02; // flags reserved bit
    expect(() => decryptWithKey(tampered2, KEY)).toThrow(DecryptionError);
  });
});

describe("extra: capabilities, isUcxe, error semantics", () => {
  it("capabilities() reports L3", () => {
    const c = capabilities();
    expect(c.parse).toBe(true);
    expect(c.integrity).toBe(true);
    expect(c.verifySignatures).toBe(true);
    expect(c.decryptDirectKey).toBe(true);
    expect(c.decryptPassphrase).toBe(true);
    expect(c.algorithms).toContain("AES-256-GCM");
    expect(c.algorithms).toContain("ChaCha20-Poly1305");
    expect(c.kdfs).toContain("argon2id");
  });

  it("isUcxe detects UCXE magic", () => {
    expect(isUcxe(fixture("plain-aesgcm.ucxe"))).toBe(true);
    expect(isUcxe(fixture("sample.ucx"))).toBe(false);
  });

  it("listFiles includes all entries; isChapterEncrypted false for plaintext", () => {
    const a = openBytes(fixture("sample.ucx"));
    expect(a.listFiles()).toContain("metadata/codex.json");
    expect(a.isChapterEncrypted("chapter-001.md")).toBe(false);
  });

  it("decryptWithKey rejects AES-CBC in direct-key mode is moot here; wrong key fails opaquely", () => {
    // 用错误密钥应抛 DecryptionError（不泄露原因）。
    const wrong = new Uint8Array(32).fill(7);
    expect(() => decryptWithKey(fixture("plain-aesgcm.ucxe"), wrong)).toThrow(
      DecryptionError,
    );
  });

  it("openBytes rejects non-ZIP input", () => {
    expect(() => openBytes(new Uint8Array([1, 2, 3, 4]))).toThrow();
  });
});
