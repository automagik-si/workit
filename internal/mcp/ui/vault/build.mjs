#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const entryPath = resolve(here, "entry.mjs");
const outPath = resolve(here, "../assets/vault.js");

export async function buildVaultBundle() {
  const esbuild = await import("esbuild");
  const result = await esbuild.build({
    entryPoints: [entryPath],
    absWorkingDir: here,
    bundle: true,
    write: false,
    format: "iife",
    platform: "browser",
    target: ["es2022"],
    charset: "utf8",
    legalComments: "none",
    minify: false,
    treeShaking: true,
    define: {
      "process.env.NODE_ENV": '"production"',
    },
    logOverride: {
      "commonjs-variable-in-esm": "silent",
    },
    banner: {
      js: "// Code generated from internal/mcp/ui/vault/entry.mjs; DO NOT EDIT.\n\"use strict\";",
    },
  });
  if (!result.outputFiles || result.outputFiles.length !== 1) {
    throw new Error("expected single esbuild output file");
  }
  return result.outputFiles[0].text;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const bundle = await buildVaultBundle();
  writeFileSync(outPath, bundle, "utf8");
}
