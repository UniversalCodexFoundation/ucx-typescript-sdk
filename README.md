[English](README_en.md) | 中文

# @unicodex/ucx

只读 TypeScript SDK，用于读取 **Unicodex UCX** 小说容器格式：

- **解析（parse）** —— ZIP 容器、mimetype 校验、`codex.json` / `struct.json` / `MANIFEST.MF`。
- **完整性（integrity）** —— 对每个 manifest 条目做 BLAKE3 + Base64 校验。
- **验签（verify）** —— Ed25519 双层签名（Layer 1 JAR-style SF/EC + Layer 2 APK-v2-style 签名块）。
- **解密（decrypt）** —— UCXE 容器：直接密钥模式 + 口令模式（Argon2id / PBKDF2），算法 AES-256-GCM / AES-256-CBC+HMAC / ChaCha20-Poly1305。

> 本 SDK **不实现**写入 / 签名 / 加密，仅做阅读器侧的读取、校验与解密。
> 实现严格对齐 [`sdk/UCX-FORMAT.md`](../UCX-FORMAT.md)（字节级规范）与 [`sdk/SDK-API.md`](../SDK-API.md)（统一 API 契约）。

## 安装

```bash
npm install @unicodex/ucx
```

运行时依赖（均为纯 JS，无原生模块，可在 Node ≥18 与现代浏览器运行）：

- [`fflate`](https://github.com/101arrowz/fflate) —— ZIP 解压
- [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) —— BLAKE3 / Argon2id / PBKDF2 / HMAC-SHA256 / SHA-256
- [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) —— AES-GCM / AES-CBC / ChaCha20-Poly1305
- [`@noble/curves`](https://github.com/paulmillr/noble-curves) —— Ed25519

X.509 证书解析（仅需提取 Ed25519 SPKI 公钥与有效期）由内置的最小 DER 解析器完成，**无额外依赖**。

## 构建

```bash
npm install
npm run build      # tsup -> dist/：ESM(index.js) + CommonJS(index.cjs) + 类型(.d.ts / .d.cts)
npm run typecheck  # tsc --noEmit 严格类型检查
npm test           # vitest run，跑 T1–T10 一致性测试
```

产物为**双格式**：`import` 解析到 `dist/index.js`（ESM），`require` 解析到 `dist/index.cjs`（CommonJS）。
纯 JS 加密/ZIP 依赖（`@noble/*` v2 为 ESM-only）已**内联打包**进产物，故两种模块系统都开箱即用、产物自包含。

## 用法

```ts
import {
  openBytes,
  open,
  isUcxe,
  decryptWithKey,
  decryptWithPassphrase,
  capabilities,
  SignatureStatus,
} from "@unicodex/ucx";

// 1) 打开归档（浏览器用 openBytes，Node 也可用 await open(path)）
const archive = openBytes(myUcxBytes);          // Uint8Array
// const archive = await open("./novel.ucx");   // 仅 Node

// 2) 元数据与目录
console.log(archive.codex.title.main);          // "Sample Novel"
console.log(archive.codex.creators[0].name);    // "UCX Team"
for (const ch of archive.chapters()) {
  console.log(ch.title, ch.path);               // "第一章" "content/chapter-001.md"
}

// 3) 读章节文本
const text = archive.readChapterText("chapter-001.md");

// 4) 完整性校验（BLAKE3 vs MANIFEST）
const integ = archive.verifyIntegrity();
console.log(integ.valid);                        // true

// 5) 签名验证（双层 Ed25519）
const sig = archive.verifySignatures();
if (sig.status === SignatureStatus.VERIFIED) {
  console.log("signer:", sig.signers[0].signerId, sig.signers[0].fingerprint);
}

// 6) 解密 UCXE 章节
if (isUcxe(archive.readChapter("secret.md"))) {
  // 直接密钥（32 字节）
  const pt1 = decryptWithKey(archive.readChapter("secret.md"), key32);
  // 或口令（自动 NFC 归一化 -> KDF）
  const pt2 = decryptWithPassphrase(archive.readChapter("secret.md"), "my passphrase");
  // 便捷方法
  const pt3 = archive.readChapterDecryptedWithPassphrase("secret.md", "my passphrase");
}
```

### 在 JavaScript 中使用（ESM 与 CommonJS）

本包**同时**发布 ESM 与 CommonJS 双产物，并为两者各自附带一套 `.d.ts` 类型声明——
因此**无需单独的 JS 版本**：这个 TypeScript SDK 即可直接被任何 JS 项目使用，且在 JS 中也能获得编译期类型提示
（编辑器 IntelliSense / `// @ts-check` / JSDoc）。

```js
// ESM（package.json "type":"module"，或 .mjs 文件）
import { openBytes, capabilities } from "@unicodex/ucx";

// CommonJS（传统 Node require，或 .cjs 文件）
const { openBytes, capabilities } = require("@unicodex/ucx");
```

JS 项目想获得类型提示，在文件顶部加 `// @ts-check`（配合编辑器或 `tsc --checkJs`）即可：

```js
// @ts-check
const { openBytes } = require("@unicodex/ucx");
const archive = openBytes(bytes);
archive.codex.title.main; // ← 有补全与类型检查
```

`exports` 映射已为 `import` / `require` 各自声明 `types`，对 `node16` / `nodenext` / `bundler`
模块解析策略均能正确解析到对应的 `.d.ts` / `.d.cts`。

### 错误模型

所有错误继承自 `UcxError`，按类别细分：

| 类 | 触发 |
|----|------|
| `InvalidFormatError` | 非 ZIP、mimetype 不符、UCX MAJOR>1、UCXE magic/version 非法 |
| `NotFoundError` | 请求的条目 / 章节不存在 |
| `ParseError` | JSON / MANIFEST 解析失败 |
| `UnsupportedError` | 该 SDK 未实现的能力 |
| `DecryptionError` | **任何**解密失败（不透明、统一文案，防 oracle） |
| `IoError` | 文件读写失败 |

```ts
import { DecryptionError } from "@unicodex/ucx";
try {
  decryptWithKey(ucxe, wrongKey);
} catch (e) {
  if (e instanceof DecryptionError) { /* 不暴露具体原因 */ }
}
```

## 能力矩阵（capabilities）

`capabilities()` 返回：

```jsonc
{
  "parse": true,              // L1 解析
  "integrity": true,         // BLAKE3 完整性
  "verifySignatures": true,  // L2 Ed25519 双层验签
  "decryptDirectKey": true,  // L3 直接密钥解密
  "decryptPassphrase": true, // L3 口令解密
  "algorithms": ["AES-256-GCM", "AES-256-CBC", "ChaCha20-Poly1305"],
  "kdfs": ["argon2id", "pbkdf2"]
}
```

本 SDK 达到 **Level 3（全功能只读阅读器）**。

| 能力 | 状态 | 说明 |
|------|------|------|
| ZIP 解析 / mimetype 校验 | ✅ | offset-0 `PK\x03\x04` 检查，mimetype 必须为第一条目 |
| MANIFEST / codex / struct 解析 | ✅ | 宽松反序列化，未知字段忽略 |
| BLAKE3 完整性 | ✅ | Base64-standard(padded) 比对 |
| Layer 1 验签（SF/EC） | ✅ | Ed25519、cert PEM 交叉校验、有效期检查 |
| Layer 2 验签（签名块） | ✅ | 分块 BLAKE3（chunk 前缀 0xA5 / top 前缀 0x5A）+ EOCD 回填 |
| AES-256-GCM 解密 | ✅ | 直接密钥 + 口令 |
| ChaCha20-Poly1305 解密 | ✅ | 直接密钥 + 口令 |
| AES-256-CBC+HMAC 解密 | ✅ | 仅口令模式（直接密钥下按规范被拒）；先验 HMAC 再解密 |
| 分块大文件（>64 MiB）解密 | ✅ | AEAD 子 nonce = `base[0..8] ‖ u32_be(idx)` |
| Argon2id / PBKDF2-HMAC-SHA256 | ✅ | 口令先 NFC 归一化；参数边界校验 |

## 一致性测试

`test/conformance.test.ts` 实现 SDK-API.md §8 的 T1–T10，断言来自 `testdata/expected.json`：

| 编号 | 内容 | 结果 |
|------|------|------|
| T1 | `codex` 字段 | ✅ |
| T2 | `chapters()` | ✅ |
| T3 | `readChapterText` | ✅ |
| T4 | `verifyIntegrity`（Base64 digest） | ✅ |
| T5 | `verifySignatures`（双层 VERIFIED，fingerprint） | ✅ |
| T6 | 未签名归档 -> UNSIGNED | ✅ |
| T7 | AES-256-GCM 直接密钥解密 | ✅ |
| T8 | ChaCha20-Poly1305 直接密钥解密 | ✅ |
| T9 | Argon2id 口令解密 | ✅ |
| T10 | 篡改密文 / 头部 -> DecryptionError | ✅ |

`testdata/` 为 `sdk/testdata/` 的本地副本，使本 SDK 自包含、可独立开源。

## Limitations

- **仅只读**：不实现写入 / 签名 / 加密（按任务范围）。
- **签名算法**：仅实现 Ed25519 + BLAKE3（算法 ID `0x0001`），与参考实现一致；RSA/ECDSA 未实现（参考实现也未实现）。
- **X.509**：仅解析 Ed25519 SPKI（OID `1.3.101.112`）证书的公钥与有效期；**不做** CA 链 / 路径校验（与参考验证器一致，证书被当作自签名、直接信任内嵌公钥，信任策略交由应用层）。非 Ed25519 证书会抛 `ParseError`。
- **分块解密**：已按规范实现（AEAD 子 nonce 拼接方案、1 MiB 块），但本仓库夹具均为小文件未触发分块路径；分块逻辑经代码审阅但未由夹具端到端覆盖。
- **`open(path)`** 仅在 Node 运行时可用（动态 `import('node:fs')`）；浏览器请用 `openBytes(bytes)`。
- **大整数**：`Size` / `ctLen` 等字段以 JS `number` 表示，UCX 实际值远小于 2^53，安全。

## 版本号说明 (Versioning)

本 SDK 采用 `X.Y.Z` 版本号（见项目 ADR-012）：
- **`X.Y`**（前两位）= 所支持的 **UCX 标准版本**（major.minor）。**前两位相同 ⇒ 支持同一 UCX 标准、对外 API 相同**。
- **`Z`**（末位）= 本 SDK 自身的补丁号（修 bug、不改对外 API）。

当前版本 **0.4.0** 对应 UCX 标准 **0.4.x**。当 UCX 标准升级到下一个 minor（如 0.5）时会有新的 SDK 线（0.5.x），
而旧标准线（0.4.x）**持续发布补丁、不被废弃**（类似 Python 对多个版本系列并行维护）。

## License

MIT OR Apache-2.0 —— 见 [LICENSE](./LICENSE)。
