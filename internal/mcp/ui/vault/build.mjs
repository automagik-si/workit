#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const srcPath = resolve(here, "shell.js");
const outPath = resolve(here, "../assets/vault.js");

export function buildVaultBundle(sourceText) {
  const stripped = sourceText.replace(/^export /gm, "");
  return [
    "// Code generated from internal/mcp/ui/vault/shell.js; DO NOT EDIT.",
    '"use strict";',
    "(() => {",
    stripped.trimEnd(),
    "",
    '  if (typeof window !== "undefined" && typeof document !== "undefined") {',
    "    const shell = createVaultShell({",
    "      window,",
    "      document,",
    "      fetch: window.fetch.bind(window),",
    "      navigator: window.navigator,",
    "      setTimeout: window.setTimeout.bind(window),",
    "      clearTimeout: window.clearTimeout.bind(window),",
    "    });",
    "    shell.installLifecycleGuards();",
    '    if (document.readyState === "loading") {',
    '      document.addEventListener("DOMContentLoaded", () => {',
    "        void shell.loadSession();",
    "      }, { once: true });",
    "    } else {",
    "      void shell.loadSession();",
    "    }",
    "  }",
    "})();",
    "",
  ].join("\n");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const source = readFileSync(srcPath, "utf8");
  const bundle = buildVaultBundle(source);
  writeFileSync(outPath, bundle, "utf8");
}
