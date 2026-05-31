// SPDX-License-Identifier: MIT OR Apache-2.0
//
// util.ts —— 通用字节 / 编码助手。
//
// 这些函数刻意只用标准库原语（无第三方依赖），并兼容 Node 与浏览器：
// - Base64 编解码用纯算法实现（不依赖 Buffer / atob），保证跨运行时一致。
// - 常量时间比较用于认证标签校验，避免计时侧信道。

const B64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// 反查表：char code -> 6-bit 值；非法字符为 -1。
const B64_LOOKUP: Int16Array = (() => {
  const t = new Int16Array(256).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i++) {
    t[B64_ALPHABET.charCodeAt(i)] = i;
  }
  return t;
})();

/** 把字节编码为 standard Base64（带 "=" padding，RFC 4648 标准字母表）。 */
export function toBase64(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  const len = bytes.length;
  for (; i + 3 <= len; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      B64_ALPHABET[(n >> 18) & 63] +
      B64_ALPHABET[(n >> 12) & 63] +
      B64_ALPHABET[(n >> 6) & 63] +
      B64_ALPHABET[n & 63];
  }
  const rem = len - i;
  if (rem === 1) {
    const n = bytes[i] << 16;
    out += B64_ALPHABET[(n >> 18) & 63] + B64_ALPHABET[(n >> 12) & 63] + "==";
  } else if (rem === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out +=
      B64_ALPHABET[(n >> 18) & 63] +
      B64_ALPHABET[(n >> 12) & 63] +
      B64_ALPHABET[(n >> 6) & 63] +
      "=";
  }
  return out;
}

/** 解码 standard Base64（容忍空白；忽略 padding 校验细节）。 */
export function fromBase64(s: string): Uint8Array {
  // 去掉所有空白字符。
  const clean = s.replace(/[^A-Za-z0-9+/=]/g, "");
  // 去掉尾部 "="。
  let end = clean.length;
  while (end > 0 && clean[end - 1] === "=") end--;
  const outLen = Math.floor((end * 6) / 8);
  const out = new Uint8Array(outLen);
  let bits = 0;
  let acc = 0;
  let oi = 0;
  for (let i = 0; i < end; i++) {
    const v = B64_LOOKUP[clean.charCodeAt(i)];
    if (v < 0) continue;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[oi++] = (acc >> bits) & 0xff;
    }
  }
  return out;
}

/** 拼接多个字节块。 */
export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

/** 字节相等（普通比较，用于非敏感场景，如证书 DER 比对）。 */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * 常量时间字节相等比较。
 * 用于认证标签（HMAC / GCM tag）校验，避免按字节短路造成的计时侧信道。
 *
 * 即使长度不同也不提前返回，而是遍历较短长度并做 XOR，
 * 最后再标记长度不等。这避免了长度差异导致的时序泄露。
 * 实际协议中调用方传入的 tag 长度由算法决定（固定 16/32 字节），
 * 攻击者无法控制长度不匹配，但为函数签名的 "constant-time" 约定完整性仍做此处理。
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  const minLen = Math.min(a.length, b.length);
  let diff = a.length ^ b.length; // 长度不等时 diff 已非零
  for (let i = 0; i < minLen; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** 把字节编码为小写 hex 字符串。 */
export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/** 写小端 u32 到一个 4 字节数组。 */
export function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  b[0] = n & 0xff;
  b[1] = (n >>> 8) & 0xff;
  b[2] = (n >>> 16) & 0xff;
  b[3] = (n >>> 24) & 0xff;
  return b;
}

/** 写大端 u32 到一个 4 字节数组（分块 nonce 用）。 */
export function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  b[0] = (n >>> 24) & 0xff;
  b[1] = (n >>> 16) & 0xff;
  b[2] = (n >>> 8) & 0xff;
  b[3] = n & 0xff;
  return b;
}
