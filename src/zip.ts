// SPDX-License-Identifier: MIT OR Apache-2.0
//
// zip.ts —— ZIP 容器读取（解压条目 + 保留原始字节供 Layer 2 使用）。
//
// 设计说明：
// - 用 fflate 的 unzipSync 做解压，得到每个条目的“解压后字节”（integrity / 解析需要）。
// - fflate 返回的对象按 ZIP 中条目出现顺序键入，因此键序即 entry order，
//   足以做“mimetype 必须是第一个条目”的检查（UCX-FORMAT §2.1）。
// - Layer 2 验证需要**原始磁盘字节**（EOCD / 中央目录偏移 / 签名块），
//   所以本模块同时保留原始 buffer，并提供一个轻量的 EOCD/CD 定位器。
//
// 注意：fflate 不暴露每个条目是否 STORED。UCX-FORMAT §2.3 指出“压缩方式不影响完整性”，
// 因此 integrity / 解析层不需要压缩元信息。mimetype 的 STORED 要求由 §2.1 的位置 +
// 内容检查覆盖（参考实现也只校验 index 0 的名字与内容，不强制 reader 校验压缩位）。

import { unzipSync } from "fflate";
import { InvalidFormatError } from "./errors.js";
import { ZIP_MAGIC } from "./constants.js";

/** 解析后的 ZIP 视图：解压条目 + 原始字节。 */
export interface ZipView {
  /** 条目名 -> 解压后字节（按 ZIP 顺序键入）。 */
  entries: Record<string, Uint8Array>;
  /** 条目名的有序列表（= ZIP 中出现顺序）。 */
  order: string[];
  /** 原始磁盘字节（Layer 2 需要）。 */
  raw: Uint8Array;
}

/**
 * 读取 ZIP 字节为 ZipView。
 *
 * @param data 原始 .ucx 字节
 * @throws InvalidFormatError 当 offset 0 不是 ZIP 本地文件头魔数，或解压失败时。
 */
export function readZip(data: Uint8Array): ZipView {
  // 要求 ZIP 本地文件头魔数在 offset 0（UCX-FORMAT §1）：拒绝“仅 EOCD”的尾部 ZIP。
  if (
    data.length < 4 ||
    data[0] !== ZIP_MAGIC[0] ||
    data[1] !== ZIP_MAGIC[1] ||
    data[2] !== ZIP_MAGIC[2] ||
    data[3] !== ZIP_MAGIC[3]
  ) {
    throw new InvalidFormatError(
      "not a UCX/ZIP archive: missing PK\\x03\\x04 local file header at offset 0",
    );
  }

  let entries: Record<string, Uint8Array>;
  try {
    // unzipSync 返回的对象按条目顺序键入（V8 字符串键保持插入顺序）。
    entries = unzipSync(data);
  } catch (e) {
    throw new InvalidFormatError(
      `failed to read ZIP archive: ${(e as Error).message}`,
    );
  }

  const order = Object.keys(entries);

  // Zip-Slip 路径遍历防护：每个条目名必须通过安全路径验证。
  // 参考 Rust ucx-types/src/path_safety.rs::validate_safe_relative_path。
  for (const name of order) {
    validateSafePath(name);
  }

  return { entries, order, raw: data };
}

// ── Zip-Slip 路径安全验证（UCX Security Requirements）──────────────────────

/**
 * Windows 保留设备名（大小写不敏感）。
 * 匹配方式：段名本身，或段名去掉扩展名后等于保留名（如 "CON.txt" 也非法）。
 * 参考 Rust ucx-types/src/path_safety.rs:97-170。
 */
const WINDOWS_RESERVED_DEVICES = new Set([
  "CON", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
]);

/**
 * 验证 ZIP 条目路径是安全的相对路径，防止 Zip-Slip 路径遍历攻击。
 *
 * 拒绝条件（对齐 Rust ucx-types/src/path_safety.rs）：
 *   1. 空字符串
 *   2. 包含任何控制字符（code < 0x20）
 *   3. 包含反斜杠 '\\'
 *   4. 以 '/' 开头（POSIX 绝对路径）
 *   5. 第二字符为 ':' 且第一字符为 ASCII 字母（Windows 驱动器前缀，如 "C:/"）
 *   6. 任何段（按 '/' 分割）等于 ".."（父目录遍历）
 *   7. 任何段匹配 Windows 保留设备名（大小写不敏感，含去除扩展名后的匹配）
 *   8. 任何段以 '.' 或 ' ' 结尾（单独的 "." 段允许，但 "foo." 不允许）
 *
 * @param path ZIP 条目名
 * @throws InvalidFormatError 路径不安全时
 */
export function validateSafePath(path: string): void {
  // 1) 空路径
  if (path.length === 0) {
    throw new InvalidFormatError("ZIP entry path is empty");
  }

  // 2) 控制字符（code < 0x20 包含 NUL）
  for (let i = 0; i < path.length; i++) {
    if (path.charCodeAt(i) < 0x20) {
      throw new InvalidFormatError(
        `ZIP entry path contains control character at index ${i}: "${path}"`,
      );
    }
  }

  // 3) 反斜杠
  if (path.includes("\\")) {
    throw new InvalidFormatError(
      `ZIP entry path contains backslash: "${path}"`,
    );
  }

  // 4) POSIX 绝对路径
  if (path.startsWith("/")) {
    throw new InvalidFormatError(
      `ZIP entry path is absolute (starts with /): "${path}"`,
    );
  }

  // 5) Windows 驱动器前缀（如 "C:/"）
  if (
    path.length >= 2 &&
    path[1] === ":" &&
    ((path.charCodeAt(0) >= 0x41 && path.charCodeAt(0) <= 0x5a) || // A-Z
     (path.charCodeAt(0) >= 0x61 && path.charCodeAt(0) <= 0x7a))   // a-z
  ) {
    throw new InvalidFormatError(
      `ZIP entry path contains Windows drive prefix: "${path}"`,
    );
  }

  // 按 '/' 分割为段，逐段检查。
  const segments = path.split("/");
  for (const seg of segments) {
    // 允许空段（连续 '/' 或尾随 '/'）— 不危险，只是格式不整洁。
    if (seg.length === 0) continue;

    // 6) 父目录遍历
    if (seg === "..") {
      throw new InvalidFormatError(
        `ZIP entry path contains parent traversal (..): "${path}"`,
      );
    }

    // 7) Windows 保留设备名（大小写不敏感）。
    // 既检查段名本身，也检查去掉扩展名后的 stem。
    const upperSeg = seg.toUpperCase();
    const dotIdx = upperSeg.indexOf(".");
    const stem = dotIdx >= 0 ? upperSeg.substring(0, dotIdx) : upperSeg;
    if (WINDOWS_RESERVED_DEVICES.has(upperSeg) || WINDOWS_RESERVED_DEVICES.has(stem)) {
      throw new InvalidFormatError(
        `ZIP entry path contains Windows reserved device name: "${path}"`,
      );
    }

    // 8) 段以 '.' 或 ' ' 结尾（单独的 "." 段允许）。
    if (seg !== "." && (seg.endsWith(".") || seg.endsWith(" "))) {
      throw new InvalidFormatError(
        `ZIP entry path segment ends with dot or space: "${path}"`,
      );
    }
  }
}

// ── 小端整数读取助手（Layer 2 用）─────────────────────────────────────────

/** 读小端 u32（返回非负数）。 */
export function readU32LE(b: Uint8Array, o: number): number {
  return (
    (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0
  );
}

/** 读小端 u64（返回 JS number；UCX 实际值远小于 2^53，安全）。 */
export function readU64LE(b: Uint8Array, o: number): number {
  const lo = readU32LE(b, o);
  const hi = readU32LE(b, o + 4);
  return hi * 0x100000000 + lo;
}

/** 读小端 u16。 */
export function readU16LE(b: Uint8Array, o: number): number {
  return b[o] | (b[o + 1] << 8);
}

/** ZIP EOCD 定位结果。 */
export interface EocdInfo {
  /** EOCD 记录起始偏移（指向 50 4B 05 06）。 */
  eocdOffset: number;
  /** 中央目录起始偏移（EOCD+16 的 u32 LE）。 */
  cdOffset: number;
}

/**
 * 反向扫描定位 EOCD（End Of Central Directory）记录。
 *
 * 参考 UCX-FORMAT §6.2.1：找 50 4B 05 06，并校验 comment-length 字段与文件尾一致。
 * @returns EOCD 信息；找不到合法 EOCD 时返回 null。
 */
export function findEocd(data: Uint8Array): EocdInfo | null {
  // EOCD 最小长度 22 字节。注释长度 0..65535，故最多向前扫 22+65535 字节。
  const minEocd = 22;
  if (data.length < minEocd) return null;
  const maxBack = Math.min(data.length, minEocd + 0xffff);
  const start = data.length - minEocd;
  const lowerBound = data.length - maxBack;
  for (let i = start; i >= lowerBound; i--) {
    if (
      data[i] === 0x50 &&
      data[i + 1] === 0x4b &&
      data[i + 2] === 0x05 &&
      data[i + 3] === 0x06
    ) {
      // 校验 comment-length 与文件实际尾部长度一致（防误命中）。
      const commentLen = readU16LE(data, i + 20);
      if (i + minEocd + commentLen === data.length) {
        const cdOffset = readU32LE(data, i + 16);
        return { eocdOffset: i, cdOffset };
      }
    }
  }
  return null;
}
