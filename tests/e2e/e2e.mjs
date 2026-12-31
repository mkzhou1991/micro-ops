#!/usr/bin/env node
// CLI entry for the MicroOps console E2E smoke suite.
//
// Usage (from tests/e2e or via scripts/qa/e2e.mjs from repo root):
//   node e2e.mjs [--shots DIR] [--report FILE] [--url URL] [--headed]
// Environment: MICROMGR_URL, MICROMGR_ADMIN_USER, MICROMGR_ADMIN_PASSWORD,
//   MICROMGR_TOTP_SECRET, SHOT_DIR, E2E_REPORT, MICROMGR_E2E_* (see README).
import { runSmoke, REPO_ROOT } from './lib/smoke.mjs';

const USAGE = `MicroOps E2E smoke runner

Usage:
  node tests/e2e/e2e.mjs [options]            (or: node scripts/qa/e2e.mjs [options])

Options:
  --shots <dir>    Screenshot directory (default: $SHOT_DIR or .tmp/e2e-shots; relative to repo root)
  --report <file>  JSON report path (default: <shots>/e2e-report.json; relative to repo root)
  --url <url>      Base URL (default: $MICROMGR_URL or http://127.0.0.1:18080)
  --headed         Run Chromium headed (default headless)
  -h, --help       Show this help

Environment:
  MICROMGR_URL, MICROMGR_ADMIN_USER, MICROMGR_ADMIN_PASSWORD, MICROMGR_TOTP_SECRET
  SHOT_DIR, E2E_REPORT (CLI flags win over env)
  MICROMGR_TOTP_SECRET falls back to totp_secret in .tmp/dev-session.json (local only)
  MICROMGR_E2E_LAUNCH_TIMEOUT_MS  Browser launch timeout (default 240000)
  MICROMGR_E2E_CREATE_TOKEN=0     Skip the real POST /enrollment-tokens in the /hosts wizard
  MICROMGR_E2E_ALLOW_SETUP=1      Allow automated /setup init when system is not initialized
                                  (also needs MICROMGR_SETUP_TOKEN; optional MICROMGR_SETUP_EMAIL)
  MICROMGR_BROWSER_CHANNEL        Playwright channel (default "chromium"; empty = Playwright default)
  MICROMGR_BROWSER_EXE            Explicit Chromium executable path (overrides channel)

Exit codes: 0 = all checks passed, 1 = failed checks, 2 = fatal (e.g. browser launch failed).
Secrets (password/TOTP/raw tokens/cookies) are never written to the report.`;

function parseArgs(argv) {
  const out = { help: false, error: false };
  const takeValue = (i, name) => {
    const v = argv[i + 1];
    if (v === undefined || v.startsWith('--')) {
      console.error(`[e2e] option ${name} requires a value`);
      out.help = true;
      out.error = true;
      return null;
    }
    return v;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') out.help = true;
    else if (a === '--headed') out.headed = true;
    else if (a === '--shots' || a === '--report' || a === '--url') {
      const v = takeValue(i, a);
      if (v !== null) { out[a.slice(2)] = v; i++; }
    } else if (a.startsWith('--shots=')) out.shots = a.slice('--shots='.length);
    else if (a.startsWith('--report=')) out.report = a.slice('--report='.length);
    else if (a.startsWith('--url=')) out.url = a.slice('--url='.length);
    else {
      console.error(`[e2e] unknown argument: ${a}`);
      out.help = true;
      out.error = true;
    }
  }
  return out;
}

function printSummary(report, reportPath, shotDir) {
  const s = report.summary || {};
  const out = [];
  out.push('');
  out.push('================ MicroOps E2E summary ================');
  out.push(`overall: ${String(s.overall || 'unknown').toUpperCase()}  target: ${report.targetUrl}  duration: ${((report.durationMs || 0) / 1000).toFixed(1)}s`);
  if (report.browser) out.push(`browser: Chromium ${report.browser.version} (launch ${(report.browser.launchMs / 1000).toFixed(1)}s)`);
  if (report.fatal) out.push(`FATAL: ${report.fatal.message}`);
  out.push(`auth: ok=${report.auth.ok} viaSetup=${report.auth.viaSetup} role=${report.auth.user?.role ?? 'n/a'} me=${report.auth.meStatus ?? 'n/a'} failure=${report.auth.failure ? `${report.auth.failure.stage}: ${report.auth.failure.alert}` : 'none'}`);
  out.push(`routes: ${s.routes?.passed ?? 0} passed / ${s.routes?.failed ?? 0} failed / ${s.routes?.skipped ?? 0} skipped (total ${s.routes?.total ?? 0})`);
  for (const r of report.routes) {
    out.push(`  ${r.passed ? 'PASS' : 'FAIL'} ${r.path.padEnd(10)} h1="${r.h1}" textLen=${r.textLen} pageErrors=${r.pageErrors.length} consoleErrors=${r.consoleErrors.length} apiErrors=${r.apiErrors.length}${r.passed ? '' : `  reasons=${r.failureReasons.join(',')}`}`);
  }
  out.push(`public pages: ${s.publicPages?.passed ?? 0} passed / ${s.publicPages?.failed ?? 0} failed (total ${s.publicPages?.total ?? 0})`);
  for (const key of Object.keys(report.publicPages || {})) {
    const p = report.publicPages[key];
    out.push(`  ${p.passed ? 'PASS' : 'FAIL'} ${key.padEnd(14)} final=${p.finalPath} overflow=${p.overflowX}px pageErrors=${p.pageErrors.length} jsConsoleErrors=${p.jsConsoleErrors.length} reactWarnings=${p.reactWarnings.length}`);
  }
  out.push(`interactions: ${s.interactions?.passed ?? 0} passed / ${s.interactions?.failed ?? 0} failed (total ${s.interactions?.total ?? 0})`);
  for (const [key, i] of Object.entries(report.interactions || {})) {
    if (!i || !i.attempted) continue;
    out.push(`  ${i.ok ? 'PASS' : 'FAIL'} ${key}${i.ok ? '' : ` failures=${(i.failures || []).join(',')}`}`);
  }
  out.push(`rules: ${s.rules?.passed ?? 0} passed / ${s.rules?.failed ?? 0} failed (total ${s.rules?.total ?? 0})`);
  for (const [name, r] of Object.entries(report.rules || {})) {
    if (!r) continue;
    let ruleDetail = '';
    if (!r.passed) ruleDetail = name === 'dashboardNoOnboardButton' ? ` -> ${r.violations?.length ?? 0} violation(s)` : ` -> count=${r.count}`;
    out.push(`  ${r.passed ? 'PASS' : 'FAIL'} ${name}${ruleDetail}`);
  }
  out.push(`mobile: login=${s.mobile?.loginOk} setup=${s.mobile?.setupOk} dashboard=${s.mobile?.dashboardOk}`);
  out.push(`JS runtime issues: pageErrors=${s.pageErrorsCount ?? 0} jsConsoleErrors=${s.jsConsoleErrorsCount ?? 0} reactWarnings=${s.reactWarningsCount ?? 0}`);
  const api = s.pendingApi || [];
  out.push(`API 4xx/5xx (${api.length} unique):`);
  for (const e of api) out.push(`  [${e.status}] ${e.method} ${e.path}${e.expected ? ' [expected]' : ''}  -> ${e.category}  (${(e.phases || []).slice(0, 6).join(', ')}${(e.phases || []).length > 6 ? ', …' : ''})`);
  const defs = report.findings?.frontendRuntimeDefects || [];
  out.push(`frontend runtime defects: ${defs.length}`);
  for (const d of defs.slice(0, 12)) out.push(`  [${d.type}] ${d.target}: ${(d.reasons || []).join(',')} ${d.detail ? '| ' + d.detail : ''}`);
  const rv = report.findings?.ruleViolations || [];
  out.push(`rule violations: ${rv.length}`);
  for (const d of rv) out.push(`  ${d.name}: ${d.detail}`);
  const layout = report.findings?.uiLayoutIssues || [];
  if (layout.length) {
    out.push(`layout issues (${layout.length}):`);
    for (const l of layout.slice(0, 12)) out.push(`  [${l.type}] ${l.target}: ${l.detail}`);
  }
  out.push(`screenshots: ${report.screenshots?.length ?? 0} -> ${shotDir}`);
  out.push(`report: ${reportPath}`);
  out.push('======================================================');
  console.log(out.join('\n'));
}

const args = parseArgs(process.argv.slice(2));
if (args.help) {
  console.log(USAGE);
  process.exit(args.error ? 2 : 0);
}

try {
  const result = await runSmoke({ ...args, log: (m) => console.log(`[e2e] ${m}`) });
  printSummary(result.report, result.reportPath, result.shotDir);
  process.exit(result.exitCode);
} catch (e) {
  console.error('[e2e] unexpected failure:', e?.stack || e?.message || e);
  console.error(`[e2e] repo root: ${REPO_ROOT}`);
  process.exit(2);
}
