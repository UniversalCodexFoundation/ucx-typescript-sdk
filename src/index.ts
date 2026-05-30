// SPDX-License-Identifier: MIT OR Apache-2.0
//
// index.ts —— @unicodex/ucx 公共入口（public API surface）。
//
// 集中 re-export 数据模型、错误、常量、操作函数与 UcxArchive 句柄类。
// 提供模块级操作：open / openBytes / isUcxe / decryptWithKey /
// decryptWithPassphrase / capabilities，对应 SDK-API.md §4。

import { UcxArchive } from "./archive.js";
import { Capabilities } from "./types.js";

// ── 类型 / 数据模型 ────────────────────────────────────────────────────────
export type {
  Codex,
  Title,
  Creator,
  Identifier,
  Series,
  Publisher,
  Structure,
  StructureNode,
  Chapter,
  Manifest,
  ManifestEntry,
  IntegrityResult,
  IntegrityEntry,
  SignatureResult,
  Signer,
  Capabilities,
} from "./types.js";
export { SignatureStatus } from "./types.js";

// ── 错误 ───────────────────────────────────────────────────────────────────
export {
  UcxError,
  InvalidFormatError,
  NotFoundError,
  ParseError,
  UnsupportedError,
  DecryptionError,
  IoError,
} from "./errors.js";

// ── 量化常量（§6）─────────────────────────────────────────────────────────
export * from "./constants.js";

// ── 句柄类 ─────────────────────────────────────────────────────────────────
export { UcxArchive } from "./archive.js";

// ── UCXE 模块级解密操作（§4.6）─────────────────────────────────────────────
export { isUcxe, decryptWithKey, decryptWithPassphrase } from "./ucxe.js";

/**
 * 从内存字节打开 UCX 归档（推荐，跨运行时可用）。
 * @param data .ucx 原始字节
 */
export function openBytes(data: Uint8Array): UcxArchive {
  return UcxArchive.openBytes(data);
}

/**
 * 从文件路径打开 UCX 归档（仅 Node：动态 import 'node:fs'）。
 * 浏览器环境请用 openBytes。
 * @param path 文件路径
 */
export async function open(path: string): Promise<UcxArchive> {
  // 动态导入以避免在浏览器打包时强制引入 node:fs。
  const { readFileSync } = await import("node:fs");
  const buf = readFileSync(path);
  // Buffer 是 Uint8Array 的子类，直接传入。
  return UcxArchive.openBytes(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength), path);
}

/**
 * 声明本 SDK 达到的能力等级（§7）。
 *
 * 本实现达到 L3（解析 + 完整性 + 验签 + 解密），全部能力可用。
 */
export function capabilities(): Capabilities {
  return {
    parse: true,
    integrity: true,
    verifySignatures: true,
    decryptDirectKey: true,
    decryptPassphrase: true,
    algorithms: ["AES-256-GCM", "AES-256-CBC", "ChaCha20-Poly1305"],
    kdfs: ["argon2id", "pbkdf2"],
  };
}
