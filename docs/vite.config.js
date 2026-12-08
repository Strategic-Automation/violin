import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const docsRoot = dirname(fileURLToPath(import.meta.url));
const staticFiles = [
  "assets/demo.cast",
  "demo-report.md",
  "demo-manifest.json",
  "DEMO.md",
  "BENCHMARKS.md",
];

function copyStaticDemoArtifacts() {
  return {
    name: "copy-static-demo-artifacts",
    closeBundle() {
      const distRoot = resolve(docsRoot, "dist");
      for (const rel of staticFiles) {
        const src = resolve(docsRoot, rel);
        const dest = resolve(distRoot, rel);
        mkdirSync(dirname(dest), { recursive: true });
        copyFileSync(src, dest);
      }
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [copyStaticDemoArtifacts()],
  server: { host: "0.0.0.0", allowedHosts: ["terminal.local"] },
  build: {
    rollupOptions: {
      input: Object.fromEntries(
        [
          "index",
          "guide",
          "guard",
          "coverage",
          "tools",
          "engineering",
          "review",
          "support",
          "demo",
        ].map((name) => [
          name,
          fileURLToPath(new URL(`./${name}.html`, import.meta.url)),
        ]),
      ),
    },
  },
});
