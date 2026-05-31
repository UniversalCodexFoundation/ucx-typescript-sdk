// SPDX-License-Identifier: MIT OR Apache-2.0
//
// ucxe.ts —— UCXE 加密容器解析与解密（UCX-FORMAT §7、§8）。
//
// 支持：
//   - 直接密钥模式（KDF=None）：32 字节密钥；AES-CBC 在此模式被拒。
//   - 口令模式（KDF=Argon2id / PBKDF2）：passphrase 先 NFC 归一化再进 KDF。
//   - 算法：AES-256-GCM、ChaCha20-Poly1305、AES-256-CBC+HMAC-SHA256。
//   - 分块（明文 > 64 MiB）：仅 AEAD；CBC 永不分块。
//
// ⚠️ 安全：所有解密失败统一折叠为不透明 DecryptionError（防 oracle）。仅参数/IO 阶段
// 才可能抛其它错误，但本模块的公开入口在 archive/index 层统一兜底为 DecryptionError。

import { gcm, cbc } from "@noble/ciphers/aes.js";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { argon2id } from "@noble/hashes/argon2.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import {
  UCXE_MAGIC,
  UCXE_FORMAT_VERSION,
  ALGO_AES_256_GCM,
  ALGO_AES_256_CBC,
  ALGO_CHACHA20_POLY1305,
  KDF_NONE,
  KDF_ARGON2ID,
  KDF_PBKDF2_HMAC_SHA256,
  AEAD_NONCE_LEN,
  CBC_IV_LEN,
  GCM_TAG_LEN,
  CBC_MAC_LEN,
  SALT_LEN,
  ARGON2_VERSION,
  ARGON2_MIN_MEM_KIB,
  ARGON2_MAX_MEM_KIB,
  ARGON2_MIN_TIME,
  ARGON2_MAX_TIME,
  ARGON2_MIN_PARALLELISM,
  ARGON2_MAX_PARALLELISM,
  PBKDF2_MIN_ITERS,
  PBKDF2_MAX_ITERS,
} from "./constants.js";
import { DecryptionError } from "./errors.js";
import {
  readU16LE,
  readU32LE,
  readU64LE,
} from "./zip.js";
import { concatBytes, constantTimeEqual, u32be, u32le } from "./util.js";

/** 解析后的 UCXE 头部与负载。 */
interface UcxeParsed {
  /** 原始 8 字节 header（magic|ver|algo|kdf|flags），AAD 用。 */
  header8: Uint8Array;
  algo: number;
  kdf: number;
  /** 原始 flags 字节（含 reserved bits）。 */
  flags: number;
  /** bit0：是否分块。 */
  chunked: boolean;
  /** KDF 参数块原始字节（0/4/12），AAD 用。 */
  kdfParams: Uint8Array;
  salt: Uint8Array;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

/** 判断字节是否为 UCXE（前 4 字节 == magic）。 */
export function isUcxe(data: Uint8Array): boolean {
  return (
    data.length >= 4 &&
    data[0] === UCXE_MAGIC[0] &&
    data[1] === UCXE_MAGIC[1] &&
    data[2] === UCXE_MAGIC[2] &&
    data[3] === UCXE_MAGIC[3]
  );
}

/** 按算法返回 tag 长度。 */
function tagLen(algo: number): number {
  switch (algo) {
    case ALGO_AES_256_GCM:
      return GCM_TAG_LEN;
    case ALGO_CHACHA20_POLY1305:
      return GCM_TAG_LEN; // 16
    case ALGO_AES_256_CBC:
      return CBC_MAC_LEN; // 32
    default:
      throw new DecryptionError();
  }
}

/**
 * 解析 UCXE 二进制。字段序（UCX-FORMAT §7.2）：
 * magic(4)|ver(1)|algo(1)|kdf(1)|flags(1)|KDF参数(0/4/12)|saltLen(u16)|salt|
 * ivLen(u16)|iv|ctLen(u64)|ciphertext|tag。整数 LE。
 *
 * 解析失败一律抛 DecryptionError（不透明）。
 */
function parseUcxe(data: Uint8Array): UcxeParsed {
  try {
    if (!isUcxe(data)) throw new DecryptionError();
    let o = 4;
    const ver = data[o++];
    if (ver !== UCXE_FORMAT_VERSION) throw new DecryptionError();
    const algo = data[o++];
    const kdf = data[o++];
    const flags = data[o++];
    const chunked = (flags & 0x01) !== 0;
    const header8 = data.slice(0, 8);

    // KDF 参数块。
    let kdfParams: Uint8Array;
    if (kdf === KDF_NONE) {
      kdfParams = new Uint8Array(0);
    } else if (kdf === KDF_ARGON2ID) {
      kdfParams = data.slice(o, o + 12);
      o += 12;
      // 参数边界校验（解密前 refuse out-of-range，UCX-FORMAT §8.1）。
      const mem = readU32LE(kdfParams, 0);
      const time = readU32LE(kdfParams, 4);
      const par = readU32LE(kdfParams, 8);
      if (
        mem < ARGON2_MIN_MEM_KIB ||
        mem > ARGON2_MAX_MEM_KIB ||
        time < ARGON2_MIN_TIME ||
        time > ARGON2_MAX_TIME ||
        par < ARGON2_MIN_PARALLELISM ||
        par > ARGON2_MAX_PARALLELISM // 安全：参考 Argon2 C 库 uint8 限制，parallelism <= 255。
      ) {
        throw new DecryptionError();
      }
    } else if (kdf === KDF_PBKDF2_HMAC_SHA256) {
      kdfParams = data.slice(o, o + 4);
      o += 4;
      const iters = readU32LE(kdfParams, 0);
      if (iters < PBKDF2_MIN_ITERS || iters > PBKDF2_MAX_ITERS) {
        throw new DecryptionError();
      }
    } else {
      throw new DecryptionError();
    }

    // 算法合法性。
    if (
      algo !== ALGO_AES_256_GCM &&
      algo !== ALGO_AES_256_CBC &&
      algo !== ALGO_CHACHA20_POLY1305
    ) {
      throw new DecryptionError();
    }

    // salt。
    const saltLen = readU16LE(data, o);
    o += 2;
    if (saltLen > 1024) throw new DecryptionError();
    const salt = data.slice(o, o + saltLen);
    o += saltLen;

    // iv。
    const ivLen = readU16LE(data, o);
    o += 2;
    if (ivLen > 256) throw new DecryptionError();
    const iv = data.slice(o, o + ivLen);
    o += ivLen;

    // ciphertext。
    const ctLen = readU64LE(data, o);
    o += 8;
    if (ctLen > 16 * 1024 * 1024 * 1024) throw new DecryptionError();
    const tLen = tagLen(algo);
    if (o + ctLen + tLen > data.length) throw new DecryptionError();
    const ciphertext = data.slice(o, o + ctLen);
    o += ctLen;
    const tag = data.slice(o, o + tLen);

    return {
      header8,
      algo,
      kdf,
      flags,
      chunked,
      kdfParams,
      salt,
      iv,
      ciphertext,
      tag,
    };
  } catch {
    // 任何解析异常都折叠为不透明错误。
    throw new DecryptionError();
  }
}

/** 构造 AEAD 的 AAD = header(8) ‖ kdf_params ‖ salt（用原始 flags）。 */
function buildAeadAad(p: UcxeParsed): Uint8Array {
  return concatBytes(p.header8, p.kdfParams, p.salt);
}

/** 经 KDF 从口令派生密钥（NFC 已在调用前完成）。dkLen=32(AEAD) 或 64(CBC)。 */
function deriveKey(p: UcxeParsed, passUtf8: Uint8Array, dkLen: number): Uint8Array {
  // 口令模式 salt 必须恰好 16 字节。
  if (p.salt.length !== SALT_LEN) throw new DecryptionError();
  if (p.kdf === KDF_ARGON2ID) {
    const mem = readU32LE(p.kdfParams, 0);
    const time = readU32LE(p.kdfParams, 4);
    const par = readU32LE(p.kdfParams, 8);
    return argon2id(passUtf8, p.salt, {
      m: mem,
      t: time,
      p: par,
      dkLen,
      version: ARGON2_VERSION,
    });
  } else if (p.kdf === KDF_PBKDF2_HMAC_SHA256) {
    const iters = readU32LE(p.kdfParams, 0);
    return pbkdf2(sha256, passUtf8, p.salt, { c: iters, dkLen });
  }
  throw new DecryptionError();
}

/** AES-GCM 解密（非分块）。 */
function decGcm(key: Uint8Array, iv: Uint8Array, ct: Uint8Array, tag: Uint8Array, aad: Uint8Array): Uint8Array {
  if (iv.length !== AEAD_NONCE_LEN || tag.length !== GCM_TAG_LEN) {
    throw new DecryptionError();
  }
  return gcm(key, iv, aad).decrypt(concatBytes(ct, tag));
}

/** ChaCha20-Poly1305 解密（非分块）。 */
function decChacha(key: Uint8Array, iv: Uint8Array, ct: Uint8Array, tag: Uint8Array, aad: Uint8Array): Uint8Array {
  if (iv.length !== AEAD_NONCE_LEN || tag.length !== GCM_TAG_LEN) {
    throw new DecryptionError();
  }
  return chacha20poly1305(key, iv, aad).decrypt(concatBytes(ct, tag));
}

/** 派生第 index 个分块的 nonce = base[0..8] ‖ u32_be(index)。 */
function chunkNonce(base: Uint8Array, index: number): Uint8Array {
  return concatBytes(base.subarray(0, 8), u32be(index));
}

/**
 * 解密分块 AEAD 流（GCM / ChaCha）。
 *
 * 安全关键：AAD 必须绑定 chunk_count（防截断攻击）。
 * chunk_aad = file_aad || u32_le(chunk_count)，参考 Rust ucx-crypto/src/chunked.rs:135-140。
 */
function decChunkedAead(
  algo: number,
  key: Uint8Array,
  baseNonce: Uint8Array,
  stream: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  // 流格式：chunk_count:u32 LE，重复 { size:u32 LE, ciphertext, tag:16 }。
  let o = 0;
  if (stream.length < 4) throw new DecryptionError();
  const count = readU32LE(stream, o);
  o += 4;
  // 安全：chunk_count 合理性校验，防止恶意构造的超大值导致资源耗尽（DoS）。
  // 硬上限 16777216（2^24），且不能超过剩余数据按最小块（16 字节 tag）估算的上限。
  const MAX_CHUNK_COUNT = 16777216;
  const remainingLen = stream.length - o;
  const maxByData = Math.floor(remainingLen / 16); // 每个 chunk 至少含 16 字节 tag
  if (count > MAX_CHUNK_COUNT || count > maxByData) {
    throw new DecryptionError();
  }
  // 构造 chunk_aad = file_aad || u32_le(chunk_count)，将分块总数绑定到 AAD，
  // 防止攻击者截断尾部分块后篡改 chunk_count 字段而不被检测到。
  const chunkAad = concatBytes(aad, u32le(count));
  const parts: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    const size = readU32LE(stream, o);
    o += 4;
    const ct = stream.subarray(o, o + size);
    o += size;
    const tag = stream.subarray(o, o + 16);
    o += 16;
    const nonce = chunkNonce(baseNonce, i);
    const ctAndTag = concatBytes(ct, tag);
    const pt =
      algo === ALGO_AES_256_GCM
        ? gcm(key, nonce, chunkAad).decrypt(ctAndTag)
        : chacha20poly1305(key, nonce, chunkAad).decrypt(ctAndTag);
    parts.push(pt);
  }
  return concatBytes(...parts);
}

/**
 * 去除 PKCS#7 padding（常量时间实现）。非法 padding -> DecryptionError。
 *
 * 纵深防御：虽然 HMAC 验证在 CBC 解密之前以常量时间完成（外部攻击者
 * 无法直接利用此处的时序差异），但仍使用常量时间比较以遵循最佳实践。
 */
function pkcs7Unpad(data: Uint8Array): Uint8Array {
  if (data.length === 0 || data.length % 16 !== 0) throw new DecryptionError();
  const pad = data[data.length - 1];
  if (pad < 1 || pad > 16 || pad > data.length) throw new DecryptionError();
  // 常量时间：遍历所有可能的 padding 位置，用位运算累积差异，
  // 避免 early-return 造成的时序差异。
  let diff = 0;
  for (let i = data.length - pad; i < data.length; i++) {
    diff |= data[i] ^ pad;
  }
  if (diff !== 0) throw new DecryptionError();
  return data.slice(0, data.length - pad);
}

/** AES-CBC + HMAC-SHA256 解密：先验 HMAC，再解密 + 去 padding。 */
function decCbc(
  encKey: Uint8Array,
  macKey: Uint8Array,
  p: UcxeParsed,
): Uint8Array {
  if (p.iv.length !== CBC_IV_LEN || p.tag.length !== CBC_MAC_LEN) {
    throw new DecryptionError();
  }
  // HMAC 覆盖 header(8) ‖ iv ‖ ciphertext（CBC 的 AAD 只是 8 字节 header）。
  const macInput = concatBytes(p.header8, p.iv, p.ciphertext);
  const expected = hmac(sha256, macKey, macInput);
  if (!constantTimeEqual(expected, p.tag)) throw new DecryptionError();
  // 验证通过后 AES-CBC 解密（禁用库内 padding，手动去 PKCS#7）。
  const padded = cbc(encKey, p.iv, { disablePadding: true }).decrypt(p.ciphertext);
  return pkcs7Unpad(padded);
}

/**
 * 直接密钥解密（KDF=None）。key 必须 32 字节。AES-CBC 在此模式被拒（需 64 字节）。
 */
export function decryptWithKey(ucxe: Uint8Array, key: Uint8Array): Uint8Array {
  try {
    if (key.length !== 32) throw new DecryptionError();
    const p = parseUcxe(ucxe);
    if (p.kdf !== KDF_NONE) throw new DecryptionError();
    if (p.algo === ALGO_AES_256_CBC) throw new DecryptionError(); // 直接密钥下 CBC 被拒
    const aad = buildAeadAad(p);
    if (p.chunked) {
      return decChunkedAead(p.algo, key, p.iv, p.ciphertext, aad);
    }
    if (p.algo === ALGO_AES_256_GCM) {
      return decGcm(key, p.iv, p.ciphertext, p.tag, aad);
    }
    return decChacha(key, p.iv, p.ciphertext, p.tag, aad);
  } catch (e) {
    // 统一不透明错误。
    if (e instanceof DecryptionError) throw e;
    throw new DecryptionError();
  }
  // 注意：直接密钥模式下 key 由调用方提供，不在此处清零（调用方负责）。
}

/**
 * 口令解密（KDF≠None）。passphrase 先 NFC 归一化，再进 KDF。
 * AEAD 派生 32 字节；AES-CBC 派生 64 字节（enc=0..32, mac=32..64）。
 */
export function decryptWithPassphrase(
  ucxe: Uint8Array,
  passphrase: string,
): Uint8Array {
  // 追踪需要清零的密钥材料（best-effort，GC 语言无法保证确定性清零）。
  const keysToZero: Uint8Array[] = [];
  try {
    const p = parseUcxe(ucxe);
    if (p.kdf === KDF_NONE) throw new DecryptionError();
    // NFC 归一化后转 UTF-8 字节。
    const norm = passphrase.normalize("NFC");
    if (norm.length === 0) throw new DecryptionError(); // 空口令拒绝
    const passUtf8 = new TextEncoder().encode(norm);
    keysToZero.push(passUtf8);

    if (p.algo === ALGO_AES_256_CBC) {
      const dk = deriveKey(p, passUtf8, 64);
      keysToZero.push(dk);
      const encKey = dk.slice(0, 32);
      const macKey = dk.slice(32, 64);
      keysToZero.push(encKey, macKey);
      return decCbc(encKey, macKey, p);
    }

    // AEAD（GCM / ChaCha）。
    const key = deriveKey(p, passUtf8, 32);
    keysToZero.push(key);
    const aad = buildAeadAad(p);
    if (p.chunked) {
      return decChunkedAead(p.algo, key, p.iv, p.ciphertext, aad);
    }
    if (p.algo === ALGO_AES_256_GCM) {
      return decGcm(key, p.iv, p.ciphertext, p.tag, aad);
    }
    return decChacha(key, p.iv, p.ciphertext, p.tag, aad);
  } catch (e) {
    if (e instanceof DecryptionError) throw e;
    throw new DecryptionError();
  } finally {
    // Best-effort 清零所有派生密钥与口令字节（防止内存残留）。
    for (const k of keysToZero) {
      k.fill(0);
    }
  }
}
