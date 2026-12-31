#!/usr/bin/env node
// Repository-root wrapper for the MicroOps E2E smoke suite.
//   node scripts/qa/e2e.mjs [--shots DIR] [--report FILE] [--url URL] [--headed]
// All arguments and MICROMGR_* / SHOT_DIR / E2E_REPORT env vars are forwarded
// to tests/e2e/e2e.mjs. Dependencies live in tests/e2e (independent npm project).
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../..');
const e2eDir = path.join(repoRoot, 'tests', 'e2e');
const entry = path.join(e2eDir, 'e2e.mjs');

if (!fs.existsSync(entry)) {
  console.error(`[qa] E2E entry not found: ${entry}`);
  process.exit(2);
}
if (!fs.existsSync(path.join(e2eDir, 'node_modules', 'playwright'))) {
  console.error('[qa] tests/e2e dependencies are not installed. Run:');
  console.error('       cd tests/e2e && npm install && npx playwright install chromium');
  process.exit(2);
}

const result = spawnSync(process.execPath, [entry, ...process.argv.slice(2)], {
  cwd: repoRoot,
  env: process.env,
  stdio: 'inherit',
});

if (result.error) {
  console.error(`[qa] failed to start E2E runner: ${result.error.message}`);
  process.exit(2);
}
process.exit(result.status ?? 2);
