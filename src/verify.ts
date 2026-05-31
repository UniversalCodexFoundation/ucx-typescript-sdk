// SPDX-License-Identifier: MIT OR Apache-2.0
//
// verify.ts —— 双层 Ed25519 签名验证（UCX-FORMAT §6）。
//
// Layer 1（JAR-style SF/EC）：EC 签 SF -> SF 摘要 MANIFEST -> MANIFEST 摘要每个文件。
// Layer 2（APK-v2-style 签名块）：对“移除签名块后重组的 ZIP”做分块 BLAKE3，Ed25519 签该摘要。
//
// 状态判定严格遵循 §6 状态表：两层都在 -> 任一失败即 INVALID；仅一层在且有效 ->
// VALID_WITH_WARNINGS；都不在 -> UNSIGNED。

import { ed25519 } from "@noble/curves/ed25519.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { ZipView, findEocd, readU32LE, readU64LE } from "./zip.js";
import {
  SignatureResult,
  SignatureStatus,
  Signer,
} from "./types.js";
import {
  L2_BLOCK_MAGIC,
  L2_PAIR_ID,
  L2_CHUNK_PREFIX,
  L2_TOP_PREFIX,
  L2_CHUNK_SIZE,
} from "./constants.js";
import { toBase64, toHex, bytesEqual, constantTimeEqual, u32le, concatBytes } from "./util.js";
import { parseCertificate, pemToDer, ParsedCert } from "./x509.js";

const MAGIC_BYTES = new TextEncoder().encode(L2_BLOCK_MAGIC);

/** 安全 Ed25519 验签：异常一律视为不通过（不抛出）。 */
function safeVerify(sig: Uint8Array, msg: Uint8Array, pub: Uint8Array): boolean {
  try {
    return ed25519.verify(sig, msg, pub);
  } catch {
    return false;
  }
}

/** 检查证书当前是否在有效期内。 */
function certTimeValid(cert: ParsedCert): boolean {
  const now = Date.now();
  return now >= cert.notBefore && now <= cert.notAfter;
}

/** 判定 self-signed vs ca-issued（subject CN == issuer CN -> self-signed）。 */
function certType(cert: ParsedCert): string {
  if (
    cert.subjectCn !== undefined &&
    cert.issuerCn !== undefined &&
    cert.subjectCn === cert.issuerCn
  ) {
    return "self-signed";
  }
  return "ca-issued";
}

// ── Layer 1 ────────────────────────────────────────────────────────────────

/** 解析 .EC 二进制 blob。返回 algoId / signature / certDer。 */
function parseEc(ec: Uint8Array): {
  algoId: number;
  signature: Uint8Array;
  certDer: Uint8Array;
} {
  let o = 0;
  // 边界校验：至少需要 algoId(4) + sigLen(4) 两个字段。
  if (ec.length < 8) throw new Error("EC blob too short");
  const algoId = readU32LE(ec, o);
  o += 4;
  const sigLen = readU32LE(ec, o);
  o += 4;
  // 边界校验：signature 数据 + 后续 certLen(4) 字段不能越界。
  if (sigLen > ec.length - o || o + sigLen + 4 > ec.length) {
    throw new Error("EC sigLen out of bounds");
  }
  const signature = ec.slice(o, o + sigLen);
  o += sigLen;
  const certLen = readU32LE(ec, o);
  o += 4;
  // 边界校验：certDer 数据不能越界。
  if (certLen > ec.length - o) {
    throw new Error("EC certLen out of bounds");
  }
  const certDer = ec.slice(o, o + certLen);
  return { algoId, signature, certDer };
}

/** 单个 Layer 1 签名者的验证结果。 */
interface L1SignerResult {
  signerId: string;
  valid: boolean;
  cert?: ParsedCert;
  certDer?: Uint8Array;
}

/**
 * 验证 Layer 1 全部签名者。
 * 注意：Layer 1 直接从 ZIP 读取 MANIFEST.MF 重算摘要，不需要已解析的 Manifest 结构。
 */
function verifyLayer1(
  zip: ZipView,
): { present: boolean; valid: boolean; signers: L1SignerResult[] } {
  // 找所有 META-INF/signatures/*.SF。
  const sfNames = zip.order.filter(
    (n) => n.startsWith("META-INF/signatures/") && n.endsWith(".SF"),
  );
  if (sfNames.length === 0) {
    return { present: false, valid: false, signers: [] };
  }

  // 重算整份 MANIFEST.MF 的 BLAKE3 Base64。
  const manifestBytes = zip.entries["META-INF/MANIFEST.MF"];
  const manifestDigestB64 =
    manifestBytes !== undefined ? toBase64(blake3(manifestBytes)) : "";

  const results: L1SignerResult[] = [];
  let allValid = true;

  for (const sfName of sfNames) {
    const signerId = sfName
      .slice("META-INF/signatures/".length, -3); // 去掉前缀与 ".SF"
    const sfBytes = zip.entries[sfName];
    const ecBytes = zip.entries[`META-INF/signatures/${signerId}.EC`];

    let valid = true;
    let cert: ParsedCert | undefined;
    let certDer: Uint8Array | undefined;

    if (sfBytes === undefined || ecBytes === undefined) {
      valid = false;
    } else {
      // 2) SF 内的 manifest 摘要必须等于重算值。
      const sfText = new TextDecoder("utf-8").decode(sfBytes);
      const m = sfText.match(/BLAKE3-Digest-Manifest:\s*(\S+)/);
      const digestMatches = m !== null && m[1] === manifestDigestB64;

      // 3) 解析 EC，验证 Ed25519(SF bytes)。
      let sigValid = false;
      let certTimeOk = false;
      let certPemOk = true; // 缺 PEM 视为通过（无交叉校验）。
      try {
        const ec = parseEc(ecBytes);
        certDer = ec.certDer;
        cert = parseCertificate(ec.certDer);
        sigValid = safeVerify(ec.signature, sfBytes, cert.publicKey);
        certTimeOk = certTimeValid(cert);

        // 5) cert PEM 交叉校验（若存在）。
        const pemBytes = zip.entries[`META-INF/certs/${signerId}.cert.pem`];
        if (pemBytes !== undefined) {
          const pemText = new TextDecoder("utf-8").decode(pemBytes);
          const pemDer = pemToDer(pemText, "CERTIFICATE");
          certPemOk = bytesEqual(pemDer, ec.certDer);
        }
      } catch {
        valid = false;
      }

      valid = valid && digestMatches && sigValid && certTimeOk && certPemOk;
    }

    if (!valid) allValid = false;
    results.push({ signerId, valid, cert, certDer });
  }

  return { present: true, valid: allValid, signers: results };
}

// ── Layer 2 ────────────────────────────────────────────────────────────────

/** Layer 2 定位/解析结果。 */
interface L2SignerResult {
  valid: boolean;
  cert?: ParsedCert;
  certDer?: Uint8Array;
}

/**
 * 计算 Layer 2 的分块 BLAKE3 top digest。
 * protected = 重组后 ZIP 字节（移除签名块、回填 EOCD 的 CD 偏移）。
 */
function chunkedTopDigest(protectedBytes: Uint8Array): Uint8Array {
  const chunkDigests: Uint8Array[] = [];
  if (protectedBytes.length === 0) {
    // 空输入 -> 一个空块。
    const pre = concatBytes(
      new Uint8Array([L2_CHUNK_PREFIX]),
      u32le(0),
      new Uint8Array(0),
    );
    chunkDigests.push(blake3(pre));
  } else {
    for (let i = 0; i < protectedBytes.length; i += L2_CHUNK_SIZE) {
      const chunk = protectedBytes.subarray(
        i,
        Math.min(i + L2_CHUNK_SIZE, protectedBytes.length),
      );
      const pre = concatBytes(
        new Uint8Array([L2_CHUNK_PREFIX]),
        u32le(chunk.length),
        chunk,
      );
      chunkDigests.push(blake3(pre));
    }
  }
  const top = concatBytes(
    new Uint8Array([L2_TOP_PREFIX]),
    u32le(chunkDigests.length),
    ...chunkDigests,
  );
  return blake3(top);
}

/** 验证 Layer 2 签名块。 */
function verifyLayer2(zip: ZipView): {
  present: boolean;
  valid: boolean;
  signers: L2SignerResult[];
} {
  const data = zip.raw;
  const eocd = findEocd(data);
  if (eocd === null) return { present: false, valid: false, signers: [] };
  const cdOffset = eocd.cdOffset;

  // 签名块的 magic 必须紧贴在 CD 之前的 16 字节。
  const magicStart = cdOffset - 16;
  if (magicStart < 0) return { present: false, valid: false, signers: [] };
  let magicOk = true;
  for (let i = 0; i < 16; i++) {
    if (data[magicStart + i] !== MAGIC_BYTES[i]) {
      magicOk = false;
      break;
    }
  }
  if (!magicOk) return { present: false, valid: false, signers: [] };

  // 至此 Layer 2 “存在”。任何后续解析/校验失败 -> present:true, valid:false。
  try {
    const trailingSize = readU64LE(data, magicStart - 8);
    const blockStart = cdOffset - 8 - trailingSize;
    if (blockStart < 0) return { present: true, valid: false, signers: [] };
    const leadingSize = readU64LE(data, blockStart);
    if (leadingSize !== trailingSize) {
      return { present: true, valid: false, signers: [] };
    }

    // 解析 pair：leading size(8) | pair_size(8) | pair_id(4) | signers_data。
    let o = blockStart + 8;
    const pairSize = readU64LE(data, o);
    o += 8;
    const pairId = readU32LE(data, o);
    o += 4;
    if (pairId !== L2_PAIR_ID) {
      return { present: true, valid: false, signers: [] };
    }
    // 安全：pairSize 必须 >= 4，否则 pairSize - 4 会下溢导致越界读取。
    if (pairSize < 4) {
      return { present: true, valid: false, signers: [] };
    }
    // 安全：pairSize - 4 不能超出剩余数据长度，防止越界。
    const signersDataLen = pairSize - 4;
    if (signersDataLen > data.length - o) {
      return { present: true, valid: false, signers: [] };
    }
    const signersData = data.subarray(o, o + signersDataLen);

    // 重组 protected 内容。
    const blockSize = cdOffset - blockStart; // 整块长度
    const entries = data.subarray(0, blockStart);
    const cdAndEocd = data.subarray(cdOffset);
    const original = concatBytes(entries, cdAndEocd);
    // 回填 EOCD 的 CD-offset 字段（CD 因移除块而左移 blockSize）。
    const newEocdOffset = eocd.eocdOffset - blockSize;
    const patched = original; // concatBytes 已是新分配，可写。
    const newCdOffset = cdOffset - blockSize;
    patched[newEocdOffset + 16] = newCdOffset & 0xff;
    patched[newEocdOffset + 17] = (newCdOffset >>> 8) & 0xff;
    patched[newEocdOffset + 18] = (newCdOffset >>> 16) & 0xff;
    patched[newEocdOffset + 19] = (newCdOffset >>> 24) & 0xff;

    const recomputed = chunkedTopDigest(patched);

    // 解析单个 signer blob。
    let p = 0;
    const sdLen = readU32LE(signersData, p);
    p += 4;
    const signedData = signersData.subarray(p, p + sdLen);
    p += sdLen;
    // signature_algorithm_id（u32 LE，应为 0x00000001）；此处仅跳过，验签由 Ed25519 决定。
    p += 4;
    const sigLen = readU32LE(signersData, p);
    p += 4;
    const signature = signersData.subarray(p, p + sigLen);
    p += sigLen;
    const pubLen = readU32LE(signersData, p);
    p += 4;
    const pubKey = signersData.subarray(p, p + pubLen);
    p += pubLen;

    // 解析 signed_data：digest_algo(4) | digest(32) | cert_len(4) | cert_der。
    let q = 0;
    q += 4; // digest_algo
    const digest = signedData.subarray(q, q + 32);
    q += 32;
    const certLen = readU32LE(signedData, q);
    q += 4;
    const certDer = signedData.slice(q, q + certLen);

    // 安全：摘要比较使用常量时间，防止计时侧信道。
    const digestMatches = constantTimeEqual(recomputed, digest);
    const sigValid = safeVerify(signature, signedData, pubKey);
    let cert: ParsedCert | undefined;
    let certTimeOk = false;
    try {
      cert = parseCertificate(certDer);
      certTimeOk = certTimeValid(cert);
    } catch {
      certTimeOk = false;
    }

    const valid = digestMatches && sigValid && certTimeOk;
    return {
      present: true,
      valid,
      signers: [{ valid, cert, certDer }],
    };
  } catch {
    return { present: true, valid: false, signers: [] };
  }
}

// ── 综合 ───────────────────────────────────────────────────────────────────

/** 根据 §6 状态表与两层结果计算最终状态与合并签名者列表。 */
export function verifySignatures(zip: ZipView): SignatureResult {
  const l1 = verifyLayer1(zip);
  const l2 = verifyLayer2(zip);

  // 状态判定（UCX-FORMAT §6 表）。
  let status: SignatureStatus;
  if (!l1.present && !l2.present) {
    status = SignatureStatus.UNSIGNED;
  } else if (l1.present && l2.present) {
    status =
      l1.valid && l2.valid
        ? SignatureStatus.VERIFIED
        : SignatureStatus.INVALID;
  } else if (l1.present && !l2.present) {
    status = l1.valid
      ? SignatureStatus.VALID_WITH_WARNINGS
      : SignatureStatus.INVALID;
  } else {
    // 仅 L2 存在。
    status = l2.valid
      ? SignatureStatus.VALID_WITH_WARNINGS
      : SignatureStatus.INVALID;
  }

  // 合并签名者：以 L1 signerId 为主，按指纹关联 L2。
  const signers: Signer[] = [];
  // L2 单签名者的指纹（若可得）。
  const l2Fp =
    l2.signers.length > 0 && l2.signers[0].certDer
      ? toHex(blake3(l2.signers[0].certDer))
      : undefined;

  for (const s of l1.signers) {
    const fingerprint = s.certDer ? toHex(blake3(s.certDer)) : undefined;
    const l2Match =
      fingerprint !== undefined && l2Fp !== undefined && fingerprint === l2Fp;
    signers.push({
      signerId: s.signerId,
      subjectCn: s.cert?.subjectCn,
      fingerprint,
      certType: s.cert ? certType(s.cert) : undefined,
      layer1Valid: s.valid,
      layer2Valid: l2Match ? l2.signers[0].valid : false,
    });
  }

  // 若仅有 L2（无 L1 signer），也暴露一个匿名签名者条目。
  if (l1.signers.length === 0 && l2.signers.length > 0 && l2.signers[0].certDer) {
    const cert = l2.signers[0].cert;
    signers.push({
      signerId: "",
      subjectCn: cert?.subjectCn,
      fingerprint: l2Fp,
      certType: cert ? certType(cert) : undefined,
      layer1Valid: false,
      layer2Valid: l2.signers[0].valid,
    });
  }

  return {
    status,
    layer1Present: l1.present,
    layer1Valid: l1.valid,
    layer2Present: l2.present,
    layer2Valid: l2.valid,
    signers,
  };
}
