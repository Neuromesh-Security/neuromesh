import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

// Unit tests for pure modules (no browser, no Next.js runtime). The alias mirrors
// the "@/*" path mapping in tsconfig.json.
export default defineConfig({
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
  },
});
