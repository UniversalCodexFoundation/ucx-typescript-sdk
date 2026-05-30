// SPDX-License-Identifier: MIT OR Apache-2.0
//
// x509.ts —— 极小化 X.509 / DER 解析器，只满足 UCX 验签所需：
//   1. 从证书 DER 的 SubjectPublicKeyInfo 提取 32 字节原始 Ed25519 公钥
//      （SPKI OID 1.3.101.112，UCX-FORMAT §6.3）。
//   2. 读取 validity（notBefore / notAfter）做有效期检查。
//   3. 读取 subject CN（用于 subjectCn 与 self-signed 判定）。
//   4. 读取 issuer CN（与 subject CN 比较以判定 self-signed vs ca-issued）。
//
// 设计取舍：参考验证器**不做** CA 链 / 路径校验，把证书当作自签名、直接信任内嵌公钥，
// 信任策略交给应用层。因此我们无需完整的 X.509 库（如 @peculiar/x509，它在纯 Node 下
// 需要 reflect-metadata + WebCrypto，运行时较脆弱）。这里手写一个最小 DER 游标解析器，
// 零额外依赖、完全确定，并对每个步骤详细注释，便于人类与 LLM 审阅。
//
// DER（Distinguished Encoding Rules）基础：每个元素 = [tag(1B)] [length] [value]。
// length 短型：单字节 0x00..0x7F 即长度；长型：0x80|n 后跟 n 个长度字节（大端）。

import { ParseError } from "./errors.js";
import { ED25519_PUBKEY_LEN } from "./constants.js";

/** DER 标签常量（我们用到的子集）。 */
const TAG_SEQUENCE = 0x30;
const TAG_SET = 0x31;
const TAG_OID = 0x06;
const TAG_BIT_STRING = 0x03;
const TAG_UTCTIME = 0x17;
const TAG_GENERALIZEDTIME = 0x18;
const TAG_UTF8STRING = 0x0c;
const TAG_PRINTABLESTRING = 0x13;
const TAG_INTEGER = 0x02;

/** 解析出的最小证书信息。 */
export interface ParsedCert {
  /** 32 字节原始 Ed25519 公钥。 */
  publicKey: Uint8Array;
  /** notBefore（毫秒时间戳）。 */
  notBefore: number;
  /** notAfter（毫秒时间戳）。 */
  notAfter: number;
  /** subject 的 CommonName（若存在）。 */
  subjectCn?: string;
  /** issuer 的 CommonName（若存在）。 */
  issuerCn?: string;
}

/** 一个 DER TLV（tag-length-value）三元组及其在缓冲区内的范围。 */
interface Tlv {
  tag: number;
  /** value 的起始偏移。 */
  valueStart: number;
  /** value 的长度。 */
  valueLen: number;
  /** 整个 TLV（含 tag/length）结束后的偏移。 */
  end: number;
}

/** 在 offset 处读取一个 TLV 头。 */
function readTlv(b: Uint8Array, offset: number): Tlv {
  if (offset + 2 > b.length) throw new ParseError("DER: truncated TLV header");
  const tag = b[offset];
  let p = offset + 1;
  let len = b[p++];
  if (len & 0x80) {
    // 长型长度。
    const numBytes = len & 0x7f;
    if (numBytes === 0 || numBytes > 4) {
      throw new ParseError("DER: unsupported length encoding");
    }
    len = 0;
    for (let i = 0; i < numBytes; i++) {
      if (p >= b.length) throw new ParseError("DER: truncated length");
      len = (len << 8) | b[p++];
    }
  }
  const valueStart = p;
  const end = p + len;
  if (end > b.length) throw new ParseError("DER: value exceeds buffer");
  return { tag, valueStart, valueLen: len, end };
}

/** 把一个 OID 的 value 字节解码为点分字符串（如 "1.3.101.112"）。 */
function decodeOid(b: Uint8Array, start: number, len: number): string {
  const parts: number[] = [];
  let i = start;
  const end = start + len;
  // 第一字节编码前两个分量：first*40 + second。
  const first = b[i++];
  parts.push(Math.floor(first / 40));
  parts.push(first % 40);
  let val = 0;
  while (i < end) {
    const byte = b[i++];
    val = (val << 7) | (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join(".");
}

/** 把 ASN.1 时间字符串解析为毫秒时间戳。支持 UTCTime / GeneralizedTime。 */
function parseAsn1Time(tag: number, b: Uint8Array, start: number, len: number): number {
  const s = new TextDecoder("latin1").decode(b.subarray(start, start + len));
  // UTCTime: YYMMDDHHMMSSZ ；GeneralizedTime: YYYYMMDDHHMMSSZ。
  let year: number, mo: number, d: number, h: number, mi: number, se: number;
  // 仅接受 UTCTime / GeneralizedTime 两种时间标签。
  if (tag !== TAG_UTCTIME && tag !== TAG_GENERALIZEDTIME) {
    throw new ParseError("DER: unexpected time tag");
  }
  if (tag === TAG_UTCTIME) {
    const yy = parseInt(s.slice(0, 2), 10);
    // RFC 5280：YY < 50 -> 20YY，否则 19YY。
    year = yy < 50 ? 2000 + yy : 1900 + yy;
    mo = parseInt(s.slice(2, 4), 10);
    d = parseInt(s.slice(4, 6), 10);
    h = parseInt(s.slice(6, 8), 10);
    mi = parseInt(s.slice(8, 10), 10);
    se = parseInt(s.slice(10, 12), 10);
  } else {
    year = parseInt(s.slice(0, 4), 10);
    mo = parseInt(s.slice(4, 6), 10);
    d = parseInt(s.slice(6, 8), 10);
    h = parseInt(s.slice(8, 10), 10);
    mi = parseInt(s.slice(10, 12), 10);
    se = parseInt(s.slice(12, 14), 10);
  }
  return Date.UTC(year, mo - 1, d, h, mi, se);
}

/**
 * 从一个 Name（RDNSequence）的 TLV 中提取 CommonName（OID 2.5.4.3）。
 * Name ::= SEQUENCE OF RDN ；RDN ::= SET OF AttributeTypeAndValue ；
 * ATV ::= SEQUENCE { type OID, value ANY(string) }。
 */
function extractCn(b: Uint8Array, nameTlv: Tlv): string | undefined {
  let p = nameTlv.valueStart;
  const end = nameTlv.end;
  while (p < end) {
    const rdn = readTlv(b, p); // SET
    if (rdn.tag === TAG_SET) {
      let q = rdn.valueStart;
      while (q < rdn.end) {
        const atv = readTlv(b, q); // SEQUENCE
        if (atv.tag === TAG_SEQUENCE) {
          const oidTlv = readTlv(b, atv.valueStart);
          if (oidTlv.tag === TAG_OID) {
            const oid = decodeOid(b, oidTlv.valueStart, oidTlv.valueLen);
            const valTlv = readTlv(b, oidTlv.end);
            if (
              oid === "2.5.4.3" &&
              (valTlv.tag === TAG_UTF8STRING ||
                valTlv.tag === TAG_PRINTABLESTRING)
            ) {
              return new TextDecoder("utf-8").decode(
                b.subarray(valTlv.valueStart, valTlv.valueStart + valTlv.valueLen),
              );
            }
          }
        }
        q = atv.end;
      }
    }
    p = rdn.end;
  }
  return undefined;
}

/**
 * 解析证书 DER，提取 Ed25519 公钥、有效期与 CN。
 *
 * 证书结构：
 *   Certificate ::= SEQUENCE {
 *     tbsCertificate SEQUENCE { ... },
 *     signatureAlgorithm,
 *     signatureValue BIT STRING }
 *   tbsCertificate ::= SEQUENCE {
 *     [0] version, serialNumber INTEGER, signature, issuer Name,
 *     validity SEQUENCE { notBefore, notAfter },
 *     subject Name, subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey BIT STRING },
 *     ... extensions }
 */
export function parseCertificate(der: Uint8Array): ParsedCert {
  // 外层 Certificate SEQUENCE。
  const cert = readTlv(der, 0);
  if (cert.tag !== TAG_SEQUENCE) throw new ParseError("DER: not a certificate");
  // tbsCertificate SEQUENCE。
  const tbs = readTlv(der, cert.valueStart);
  if (tbs.tag !== TAG_SEQUENCE) throw new ParseError("DER: missing tbsCertificate");

  let p = tbs.valueStart;
  // [0] version（可选，context tag 0xA0）。跳过若存在。
  let first = readTlv(der, p);
  if (first.tag === 0xa0) {
    p = first.end;
    first = readTlv(der, p);
  }
  // serialNumber INTEGER。
  if (first.tag !== TAG_INTEGER) throw new ParseError("DER: missing serialNumber");
  p = first.end;
  // signature AlgorithmIdentifier SEQUENCE。
  const sigAlg = readTlv(der, p);
  p = sigAlg.end;
  // issuer Name SEQUENCE。
  const issuer = readTlv(der, p);
  const issuerCn = extractCn(der, issuer);
  p = issuer.end;
  // validity SEQUENCE { notBefore, notAfter }。
  const validity = readTlv(der, p);
  if (validity.tag !== TAG_SEQUENCE) throw new ParseError("DER: missing validity");
  const nb = readTlv(der, validity.valueStart);
  const na = readTlv(der, nb.end);
  const notBefore = parseAsn1Time(nb.tag, der, nb.valueStart, nb.valueLen);
  const notAfter = parseAsn1Time(na.tag, der, na.valueStart, na.valueLen);
  p = validity.end;
  // subject Name SEQUENCE。
  const subject = readTlv(der, p);
  const subjectCn = extractCn(der, subject);
  p = subject.end;
  // subjectPublicKeyInfo SEQUENCE { algorithm SEQUENCE { OID 1.3.101.112 }, subjectPublicKey BIT STRING }。
  const spki = readTlv(der, p);
  if (spki.tag !== TAG_SEQUENCE) throw new ParseError("DER: missing SPKI");
  const alg = readTlv(der, spki.valueStart);
  // 校验算法 OID = Ed25519。
  const algOid = readTlv(der, alg.valueStart);
  const oidStr = decodeOid(der, algOid.valueStart, algOid.valueLen);
  if (oidStr !== "1.3.101.112") {
    throw new ParseError(`DER: SPKI algorithm is not Ed25519 (got ${oidStr})`);
  }
  // subjectPublicKey BIT STRING：第一个 value 字节是 unused-bits 计数（0），其后是原始公钥。
  const bitString = readTlv(der, alg.end);
  if (bitString.tag !== TAG_BIT_STRING) {
    throw new ParseError("DER: SPKI subjectPublicKey not a BIT STRING");
  }
  const unusedBits = der[bitString.valueStart];
  if (unusedBits !== 0) throw new ParseError("DER: unexpected unused bits in key");
  const keyStart = bitString.valueStart + 1;
  const keyLen = bitString.valueLen - 1;
  if (keyLen !== ED25519_PUBKEY_LEN) {
    throw new ParseError(`DER: Ed25519 key length ${keyLen} != ${ED25519_PUBKEY_LEN}`);
  }
  const publicKey = der.slice(keyStart, keyStart + keyLen);

  return { publicKey, notBefore, notAfter, subjectCn, issuerCn };
}

/**
 * 解码 PEM 文本为 DER 字节。要求 PEM label 为 "CERTIFICATE"。
 * @throws ParseError 当 label 不符或解码失败。
 */
export function pemToDer(pem: string, expectedLabel = "CERTIFICATE"): Uint8Array {
  const re = new RegExp(
    `-----BEGIN ${expectedLabel}-----([\\s\\S]*?)-----END ${expectedLabel}-----`,
  );
  const m = pem.match(re);
  if (!m) {
    throw new ParseError(`PEM: missing ${expectedLabel} block`);
  }
  const b64 = m[1].replace(/\s+/g, "");
  // 复用 util 的 base64 解码（standard alphabet）。
  // 这里就地引用以避免循环依赖（util 不依赖 x509）。
  const bytes: number[] = [];
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let bits = 0;
  let acc = 0;
  for (const ch of b64) {
    if (ch === "=") break;
    const v = alpha.indexOf(ch);
    if (v < 0) continue;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}
