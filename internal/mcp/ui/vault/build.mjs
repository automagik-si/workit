#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const entryPath = resolve(here, "entry.mjs");
const outPath = resolve(here, "../assets/vault.js");

const DEFAULT_BUILD_TRUST_SET = Object.freeze({
  version: "v1",
  signers: [
    {
      id: "guest-v1-signer-01",
      pubBytes: [
        0x14, 0xc7, 0x0c, 0x7e, 0x0c, 0x4c, 0x77, 0x12,
        0x75, 0x6e, 0xbb, 0xdf, 0xd3, 0x33, 0x17, 0xbe,
        0x8f, 0xdf, 0x76, 0x35, 0x88, 0x24, 0xe6, 0x36,
        0x09, 0x89, 0x12, 0xce, 0xd8, 0x1c, 0x1f, 0xb1,
      ],
    },
  ],
});

function resolveBuildTrustSet(overrideTrustSet) {
  if (overrideTrustSet) {
    return overrideTrustSet;
  }
  const envRaw = process.env.WORKIT_VAULT_TRUST_SET_JSON;
  if (typeof envRaw === "string" && envRaw.trim().length > 0) {
    const parsed = JSON.parse(envRaw);
    if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.signers) || parsed.signers.length === 0) {
      throw new Error("WORKIT_VAULT_TRUST_SET_JSON must define a non-empty signers array");
    }
    return parsed;
  }
  return DEFAULT_BUILD_TRUST_SET;
}

export async function buildVaultBundle(options) {
  const esbuild = await import("esbuild");
  const trustSetConfig = resolveBuildTrustSet(options && options.trustSet);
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
      __WORKIT_GUEST_TRUST_SET__: JSON.stringify(trustSetConfig),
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
