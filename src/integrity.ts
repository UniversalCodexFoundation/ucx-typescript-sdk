// SPDX-License-Identifier: MIT OR Apache-2.0
//
// integrity.ts —— BLAKE3 完整性校验（UCX-FORMAT §5）。
//
// 对每个 manifest 条目：
//   1. 读取条目的解压字节。
//   2. 计算 BLAKE3 -> 32 字节原始哈希。
//   3. 编码为 standard Base64（带 padding）。
//   4. 与 manifest 中的 digest 字符串比较，相等即有效。
//
// 摘要无 salt / 前缀 / 长度框定，是对“确切解压字节”的纯 BLAKE3。

import { blake3 } from "@noble/hashes/blake3.js";
import { ZipView } from "./zip.js";
import { Manifest } from "./types.js";
import { IntegrityResult, IntegrityEntry } from "./types.js";
import { toBase64, constantTimeEqual, fromBase64 } from "./util.js";

/** 计算字节的 BLAKE3 并编码为 standard Base64（padded）。 */
export function blake3Base64(bytes: Uint8Array): string {
  return toBase64(blake3(bytes));
}

/** 对一个 ZIP 视图按 manifest 做完整性校验。 */
export function verifyIntegrity(
  zip: ZipView,
  manifest: Manifest,
): IntegrityResult {
  const entries: IntegrityEntry[] = [];
  let allValid = true;

  for (const me of manifest.entries) {
    const data = zip.entries[me.name];
    if (data === undefined) {
      // 条目缺失：算作失败（actual 空）。
      entries.push({
        name: me.name,
        expected: me.digest,
        actual: "",
        valid: false,
      });
      allValid = false;
      continue;
    }
    const actualBytes = blake3(data);
    const actual = toBase64(actualBytes);
    // 安全：使用常量时间比较，防止计时侧信道泄露摘要信息。
    const expectedBytes = fromBase64(me.digest);
    const valid = constantTimeEqual(actualBytes, expectedBytes);
    if (!valid) allValid = false;
    entries.push({ name: me.name, expected: me.digest, actual, valid });
  }

  return { valid: allValid, entries };
}
