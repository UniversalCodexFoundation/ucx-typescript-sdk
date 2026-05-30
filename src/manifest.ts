// SPDX-License-Identifier: MIT OR Apache-2.0
//
// manifest.ts —— META-INF/MANIFEST.MF 文本格式解析（UCX-FORMAT §3）。
//
// 格式为 RFC-822-ish：用空行（"\n\n"）分节，行形如 "Key: Value"
// （注意：参考解析器按**第一个 ": "（冒号+空格）**切分）。每行以 "\n" 结尾。
//
// - 主节（第一节）：Manifest-Version / UCX-Version / Created-By? / Hash-Algorithm。
// - 后续每节描述一个文件：Name / Size / {ALGO}-Digest，可选 Encrypted / Original-Size。
//
// 摘要值是 **Base64-standard(padded)** 的原始哈希，不是 hex（§3.2，load-bearing）。

import { Manifest, ManifestEntry } from "./types.js";
import { ParseError } from "./errors.js";
import { SUPPORTED_UCX_MAJOR } from "./constants.js";

/** 把一节文本解析为 key->value 映射。按第一个 ": " 切分（与参考实现一致）。 */
function parseSection(section: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const line of section.split("\n")) {
    if (line.length === 0) continue;
    // 按第一个 ": " 切分；找不到则忽略该行（容错）。
    const idx = line.indexOf(": ");
    if (idx < 0) continue;
    const key = line.slice(0, idx);
    const value = line.slice(idx + 2);
    map.set(key, value);
  }
  return map;
}

/** 解析 MANIFEST.MF 文本字节为 Manifest 结构。 */
export function parseManifest(bytes: Uint8Array): Manifest {
  const text = new TextDecoder("utf-8").decode(bytes);

  // 用空行分节。归一化 CRLF -> LF 以便统一处理（参考写入用 LF）。
  const normalized = text.replace(/\r\n/g, "\n");
  // 以一个或多个空行分隔的节。trim 掉首尾空白节。
  const rawSections = normalized.split(/\n\n+/).filter((s) => s.trim().length > 0);

  if (rawSections.length === 0) {
    throw new ParseError("MANIFEST.MF is empty or malformed");
  }

  const main = parseSection(rawSections[0]);

  const manifestVersion = main.get("Manifest-Version");
  const ucxVersion = main.get("UCX-Version");
  const hashAlgorithm = main.get("Hash-Algorithm");

  if (manifestVersion === undefined) {
    throw new ParseError("MANIFEST.MF: missing Manifest-Version");
  }
  if (ucxVersion === undefined) {
    throw new ParseError("MANIFEST.MF: missing UCX-Version");
  }
  if (hashAlgorithm === undefined) {
    throw new ParseError("MANIFEST.MF: missing Hash-Algorithm");
  }

  // 拒绝 MAJOR > 1（UCX-FORMAT §3.1）。
  const major = parseInt(ucxVersion.split(".")[0], 10);
  if (!Number.isFinite(major) || major > SUPPORTED_UCX_MAJOR) {
    throw new ParseError(
      `unsupported UCX-Version major ${ucxVersion} (> ${SUPPORTED_UCX_MAJOR})`,
    );
  }

  // 摘要 header 名为 "{ALGO}-Digest"，如 "BLAKE3-Digest"。
  const digestKey = `${hashAlgorithm}-Digest`;

  const entries: ManifestEntry[] = [];
  for (let i = 1; i < rawSections.length; i++) {
    const sec = parseSection(rawSections[i]);
    const name = sec.get("Name");
    const sizeStr = sec.get("Size");
    const digest = sec.get(digestKey);
    if (name === undefined || sizeStr === undefined || digest === undefined) {
      // 该节不是合法文件条目，跳过（容错于扩展节）。
      continue;
    }
    const size = parseInt(sizeStr, 10);
    const encryptedStr = sec.get("Encrypted");
    const encrypted = encryptedStr === "true";
    const originalSizeStr = sec.get("Original-Size");
    const entry: ManifestEntry = {
      name,
      size: Number.isFinite(size) ? size : 0,
      digest,
      encrypted,
    };
    if (originalSizeStr !== undefined) {
      const os = parseInt(originalSizeStr, 10);
      if (Number.isFinite(os)) entry.originalSize = os;
    }
    entries.push(entry);
  }

  return {
    manifestVersion,
    ucxVersion,
    createdBy: main.get("Created-By"),
    hashAlgorithm,
    entries,
  };
}
