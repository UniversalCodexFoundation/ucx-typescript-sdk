// SPDX-License-Identifier: MIT
//
// vitest 配置：测试直接走 src/ 源码（esbuild 转译），无需先 tsc。
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // Argon2id（T9）默认参数较重，给单测略放宽超时。
    testTimeout: 30000,
  },
});
