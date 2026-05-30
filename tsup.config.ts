// SPDX-License-Identifier: MIT OR Apache-2.0
//
// tsup 构建配置：产出 ESM + CommonJS 双产物 + 两套 .d.ts 类型声明。
//
// 为什么要打包（bundle）而非仅 tsc：运行时依赖 @noble/hashes、@noble/ciphers、
// @noble/curves 在 v2 是 **ESM-only**（package.json 无 require 入口）。若 CommonJS
// 产物用 require() 去加载它们会在运行时报 ERR_REQUIRE_ESM。因此把这些 ESM-only 依赖
// **内联**进产物（noExternal），使 `require('@unicodex/ucx')` 的纯 JS / CommonJS 项目
// 也能真正使用本 SDK，且仍带完整类型提示。
import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm", "cjs"], // dist/index.js (ESM) + dist/index.cjs (CommonJS)
  dts: true, // dist/index.d.ts (ESM) + dist/index.d.cts (CJS)
  sourcemap: true,
  clean: true,
  outDir: "dist",
  target: "es2022",
  treeshake: true,
  // 把纯 JS 加密/ZIP 依赖内联进产物，保证 CJS 端 require 可用、且自包含。
  noExternal: [/^@noble\//, "fflate"],
});
