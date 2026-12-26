#!/usr/bin/env node
// Copyright (c) 2026 ranxi2001
// SPDX-License-Identifier: MIT
/**
 * Self-host / local runner for the watercheck.dev online checker.
 *
 * Runs the exact same code (checker/core.js + checker/probes.js) that
 * the Pages Functions on watercheck.dev execute. Use it to audit the
 * web checker's verdicts, or to check lines you don't want to send
 * through any website at all.
 *
 * Usage:
 *   node checker/run.mjs --module inflation \
 *       --base-url https://relay.example/v1 --key-file key.txt \
 *       --model gpt-6.3-astra
 *
 * Modules: inflation | density | signature
 * The key is read from a file and never printed.
 */
import { readFileSync } from "node:fs";
import { validateBaseUrl, validateKeyAndModel, runInflation, runDensity, runSignature } from "./core.js";

const MODULES = { inflation: runInflation, density: runDensity, signature: runSignature };

function arg(name) {
  const i = process.argv.indexOf("--" + name);
  return i >= 0 ? process.argv[i + 1] : null;
}

const moduleName = arg("module");
const baseUrl = arg("base-url");
const keyFile = arg("key-file");
const model = arg("model") || "gpt-6.3-astra";

if (!MODULES[moduleName] || !baseUrl || !keyFile) {
  console.error("usage: node checker/run.mjs --module inflation|density|signature --base-url https://…/v1 --key-file key.txt [--model …]");
  process.exit(2);
}
const apiKey = readFileSync(keyFile, "utf8").trim();
const v = validateBaseUrl(baseUrl);
if (!v.ok) { console.error("base_url rejected:", v.error); process.exit(2); }
const km = validateKeyAndModel(apiKey, model);
if (!km.ok) { console.error(km.error); process.exit(2); }

const t0 = Date.now();
const result = await MODULES[moduleName]({ baseUrl: v.url, apiKey, model });
console.log(JSON.stringify({
  module: moduleName, target: v.host, model,
  checked_at: new Date().toISOString(), ms: Date.now() - t0, ...result,
}, null, 2));
