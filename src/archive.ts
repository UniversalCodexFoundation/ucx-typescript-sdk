// SPDX-License-Identifier: MIT OR Apache-2.0
//
// archive.ts —— UcxArchive 句柄类，对应 SDK-API.md §3/§4。
//
// open()/openBytes() 返回该句柄；它持有解析后的 codex/structure/manifest，
// 并支持按需读取条目、完整性校验、签名验证、章节解密便捷方法。

import { ZipView, readZip } from "./zip.js";
import {
  Codex,
  Structure,
  Manifest,
  Chapter,
  IntegrityResult,
  SignatureResult,
} from "./types.js";
import { parseManifest } from "./manifest.js";
import { parseCodex, parseStructure, flattenChapters } from "./codex.js";
import { verifyIntegrity as runIntegrity } from "./integrity.js";
import { verifySignatures as runVerify } from "./verify.js";
import { isUcxe, decryptWithKey, decryptWithPassphrase } from "./ucxe.js";
import { MIMETYPE } from "./constants.js";
import { InvalidFormatError, NotFoundError } from "./errors.js";

/**
 * 解析后的 UCX 归档句柄。
 *
 * 通过 `openBytes(data)` 或（Node 下）`open(path)` 创建。构造时已完成：
 * ZIP magic@0 校验 -> mimetype 校验 -> codex/struct/manifest 解析。
 */
export class UcxArchive {
  /** 作品元数据。 */
  public readonly codex: Codex;
  /** 内容结构树。 */
  public readonly structure: Structure;
  /** 文件哈希清单。 */
  public readonly manifest: Manifest;
  /** 来源文件路径（若由 open(path) 创建）。 */
  public readonly filePath?: string;

  /** 底层 ZIP 视图（解压条目 + 原始字节）。 */
  private readonly zip: ZipView;

  private constructor(zip: ZipView, codex: Codex, structure: Structure, manifest: Manifest, filePath?: string) {
    this.zip = zip;
    this.codex = codex;
    this.structure = structure;
    this.manifest = manifest;
    this.filePath = filePath;
  }

  /**
   * 从内存字节解析一个 UCX 归档。
   * @throws InvalidFormatError 非 ZIP / mimetype 不符 / UCX MAJOR>1。
   */
  static openBytes(data: Uint8Array, filePath?: string): UcxArchive {
    const zip = readZip(data);

    // mimetype 必须是第一个条目，且内容（trim 后）== MIMETYPE。
    if (zip.order.length === 0 || zip.order[0] !== "mimetype") {
      throw new InvalidFormatError("first ZIP entry is not 'mimetype'");
    }
    const mimeBytes = zip.entries["mimetype"];
    const mime = new TextDecoder("utf-8").decode(mimeBytes).trim();
    if (mime !== MIMETYPE) {
      throw new InvalidFormatError(
        `mimetype mismatch: got '${mime}', expected '${MIMETYPE}'`,
      );
    }

    // 解析三大核心文件。
    const codexBytes = zip.entries["metadata/codex.json"];
    const structBytes = zip.entries["content/struct.json"];
    const manifestBytes = zip.entries["META-INF/MANIFEST.MF"];
    if (!codexBytes) throw new InvalidFormatError("missing metadata/codex.json");
    if (!structBytes) throw new InvalidFormatError("missing content/struct.json");
    if (!manifestBytes) throw new InvalidFormatError("missing META-INF/MANIFEST.MF");

    const manifest = parseManifest(manifestBytes);
    const codex = parseCodex(codexBytes);
    const structure = parseStructure(structBytes);

    return new UcxArchive(zip, codex, structure, manifest, filePath);
  }

  /** 深度优先扁平化所有叶子为章节列表（文档顺序）。 */
  chapters(): Chapter[] {
    return flattenChapters(this.structure);
  }

  /** 归档内全部条目名（ZIP 顺序）。 */
  listFiles(): string[] {
    return [...this.zip.order];
  }

  /** 读 content/{file} 的原始字节（可能是 UCXE 密文）。 */
  readChapter(file: string): Uint8Array {
    const path = `content/${file}`;
    const data = this.zip.entries[path];
    if (data === undefined) {
      throw new NotFoundError(`chapter not found: ${path}`);
    }
    return data;
  }

  /** readChapter 的 UTF-8 文本便捷方法。 */
  readChapterText(file: string): string {
    return new TextDecoder("utf-8").decode(this.readChapter(file));
  }

  /** content/{file} 前 4 字节是否 == UCXE magic。 */
  isChapterEncrypted(file: string): boolean {
    return isUcxe(this.readChapter(file));
  }

  /** 读取归档内任意条目原始字节（按完整归档路径）。 */
  readEntry(name: string): Uint8Array {
    const data = this.zip.entries[name];
    if (data === undefined) {
      throw new NotFoundError(`entry not found: ${name}`);
    }
    return data;
  }

  /** 对每个 manifest 条目做 BLAKE3+Base64 完整性校验。 */
  verifyIntegrity(): IntegrityResult {
    return runIntegrity(this.zip, this.manifest);
  }

  /** Layer1 + Layer2 Ed25519 签名验证（UCX-FORMAT §6）。 */
  verifySignatures(): SignatureResult {
    return runVerify(this.zip);
  }

  /** 便捷：读章节并用直接密钥解密。 */
  readChapterDecryptedWithKey(file: string, key: Uint8Array): Uint8Array {
    return decryptWithKey(this.readChapter(file), key);
  }

  /** 便捷：读章节并用口令解密。 */
  readChapterDecryptedWithPassphrase(file: string, passphrase: string): Uint8Array {
    return decryptWithPassphrase(this.readChapter(file), passphrase);
  }
}
