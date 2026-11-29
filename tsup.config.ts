import { defineConfig } from "tsup";

export default defineConfig([
  {
    entry: {
      index: "src/index.ts",
      express: "src/adapters/express.ts",
      next: "src/adapters/next.ts",
      hono: "src/adapters/hono.ts",
      web: "src/adapters/web.ts",
      browser: "src/browser.ts",
    },
    format: ["esm", "cjs"],
    // tsup sets `baseUrl` for the DTS build, which TypeScript 6 deprecates.
    dts: { compilerOptions: { ignoreDeprecations: "6.0" } },
    clean: true,
    sourcemap: true,
    target: "es2022",
    treeshake: true,
  },
  {
    // Drop-in <script> build: window.FormSpamShield.protectForm(...)
    entry: { "form-spam-shield.browser": "src/browser.ts" },
    format: ["iife"],
    globalName: "FormSpamShield",
    minify: true,
    sourcemap: true,
    target: "es2020",
    outExtension: () => ({ js: ".min.js" }),
  },
]);
