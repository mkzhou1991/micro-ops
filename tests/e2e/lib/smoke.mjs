// MicroOps console E2E smoke suite (Playwright library mode).
//
// The suite is intentionally self-contained: one Chromium instance, a desktop
// context (1440x1000), an unauthenticated mobile context (390x844) and later an
// authenticated mobile context. Every page/phase records pageerror, console and
// /api 4xx-5xx diagnostics into its own bucket so backend gaps (404/5xx) stay
// separate from frontend JS exceptions.
import { chromium } from 'playwright';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const LIB_DIR = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(LIB_DIR, '../../..');
export const DESKTOP_VIEWPORT = { width: 1440, height: 1000 };
export const MOBILE_VIEWPORT = { width: 390, height: 844 };

const DEFAULT_URL = 'http://127.0.0.1:18080';
const DEFAULT_USER = 'admin';
const DEFAULT_PASSWORD = 'MicroOps-Admin-2026';
const E2E_TOKEN_NOTE = 'E2E 自动化冒烟令牌（可清理）';

export const ROUTES = [
  { path: '/', slug: 'dashboard', label: '总览' },
  { path: '/hosts', slug: 'hosts', label: '主机与接入' },
  { path: '/network', slug: 'network', label: '网络与端口' },
  { path: '/alerts', slug: 'alerts', label: '告警中心' },
  { path: '/probes', slug: 'probes', label: '探针与证书' },
  { path: '/runbooks', slug: 'runbooks', label: '剧本与受控动作' },
  { path: '/batch', slug: 'batch', label: '批量执行' },
  { path: '/jobs', slug: 'jobs', label: '任务中心' },
  { path: '/ssh', slug: 'ssh', label: 'Web SSH' },
  { path: '/backup', slug: 'backup', label: '备份与恢复' },
  { path: '/audit', slug: 'audit', label: '审计中心' },
  { path: '/iam', slug: 'iam', label: '用户与权限' },
  { path: '/selfmon', slug: 'selfmon', label: '平台自监控' },
  { path: '/settings', slug: 'settings', label: '系统设置' },
  { path: '/ai', slug: 'ai', label: 'AI Copilot' },
  { path: '/timeline', slug: 'timeline', label: '时间线' },
  { path: '/threats', slug: 'threats', label: '威胁告警' },
];

const API_CLASS = {
  pending_backend_or_missing_route: '待后端实现/路由未接入（404）',
  not_implemented: '接口未实现（501）',
  backend_error: '后端异常（5xx）',
  unauthenticated: '未认证（401）',
  forbidden: '无权限（403）',
  client_error: '请求错误（4xx）',
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function normalizeWS(value) {
  return String(value ?? '').replace(/\s+/g, ' ').trim();
}
function truncate(value, n) {
  const s = String(value ?? '');
  return s.length > n ? `${s.slice(0, Math.max(0, n - 1))}…` : s;
}
function oneLine(value, n = 300) {
  return truncate(normalizeWS(String(value ?? '').replace(/[\r\n\t]+/g, ' ')), n);
}
function uniqueStrings(list) {
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const key = String(item);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(item);
    }
  }
  return out;
}
function intFromEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}
function normalizeUrl(raw) {
  return String(raw || DEFAULT_URL).trim().replace(/\/+$/, '');
}

// ---------------------------------------------------------------------------
// TOTP (RFC 6238, SHA-1, 6 digits, 30s step) - Node crypto only.
// Secrets are only kept in memory and never written to the report.
// ---------------------------------------------------------------------------
export function base32Decode(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(secret || '').toUpperCase().replace(/[\s=-]/g, '');
  if (!clean || /[^A-Z2-7]/.test(clean)) throw new Error('invalid base32 TOTP secret');
  let bits = '';
  for (const ch of clean) bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  if (bytes.length === 0) throw new Error('invalid base32 TOTP secret');
  return Buffer.from(bytes);
}

export function totpCode(secret, stepOffset = 0, now = Date.now()) {
  const key = base32Decode(secret);
  const counter = BigInt(Math.floor(now / 1000 / 30) + stepOffset);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(counter);
  const digest = createHmac('sha1', key).update(buf).digest();
  const off = digest[digest.length - 1] & 0x0f;
  const code = (digest.readUInt32BE(off) & 0x7fffffff) % 1000000;
  return String(code).padStart(6, '0');
}

// ---------------------------------------------------------------------------
// Diagnostics recorder: events are appended to the bucket of the active phase.
// ---------------------------------------------------------------------------
function newRawBucket() {
  return { pageErrors: [], consoleErrors: [], consoleWarnings: [], apiErrors: [], requestFailures: [] };
}

const NETWORK_CONSOLE_RE = /^Failed to load resource:/i;
const REACT_WARN_RE = /Warning:|React does not recognize|validateDOMNesting|Each child in a list|Cannot update a component|Received `(?:true|false)` for a non-boolean|unique "key" prop/i;

function finalizeBucket(raw, phase) {
  const pageErrors = uniqueStrings(raw.pageErrors.map((e) => truncate(String(e), 1400))).slice(0, 20);
  const consoleErrorsAll = raw.consoleErrors.map((e) => truncate(normalizeWS(String(e)), 500));
  const consoleErrors = uniqueStrings(consoleErrorsAll).slice(0, 40);
  const consoleWarnings = uniqueStrings(raw.consoleWarnings.map((e) => truncate(normalizeWS(String(e)), 500))).slice(0, 40);
  const jsConsoleErrors = consoleErrors.filter((t) => !NETWORK_CONSOLE_RE.test(t));
  const networkConsoleErrors = consoleErrors.filter((t) => NETWORK_CONSOLE_RE.test(t));
  const reactWarnings = consoleWarnings.filter((t) => REACT_WARN_RE.test(t));

  const apiMap = new Map();
  for (const e of raw.apiErrors) {
    const key = `${e.method} ${e.path} ${e.status}`;
    if (!apiMap.has(key)) apiMap.set(key, { method: e.method, path: e.path, status: e.status, phase, occurrences: 0 });
    apiMap.get(key).occurrences += 1;
  }
  const reqMap = new Map();
  for (const e of raw.requestFailures) {
    const key = `${e.method} ${e.path} ${e.failure}`;
    if (!reqMap.has(key)) reqMap.set(key, { method: e.method, path: e.path, failure: e.failure, phase, occurrences: 0 });
    reqMap.get(key).occurrences += 1;
  }
  return {
    phase,
    pageErrors,
    consoleErrors,
    jsConsoleErrors,
    networkConsoleErrors,
    consoleWarnings,
    reactWarnings,
    apiErrors: [...apiMap.values()].slice(0, 80),
    requestFailures: [...reqMap.values()].slice(0, 30),
    counts: {
      pageErrors: raw.pageErrors.length,
      consoleErrors: raw.consoleErrors.length,
      consoleWarnings: raw.consoleWarnings.length,
      apiErrors: raw.apiErrors.length,
      requestFailures: raw.requestFailures.length,
    },
  };
}

function createRecorder() {
  const buckets = {};
  const active = { name: 'init', raw: newRawBucket() };
  return {
    buckets,
    begin(name) {
      active.name = name;
      active.raw = newRawBucket();
    },
    end() {
      const fin = finalizeBucket(active.raw, active.name);
      buckets[active.name] = fin;
      return fin;
    },
    attach(page) {
      page.on('pageerror', (err) => {
        active.raw.pageErrors.push(String(err?.stack || err?.message || err));
      });
      page.on('console', (msg) => {
        let text = '';
        try { text = msg.text(); } catch { /* ignore */ }
        if (!text) return;
        const type = msg.type();
        if (type === 'error') active.raw.consoleErrors.push(text);
        else if (type === 'warning') active.raw.consoleWarnings.push(text);
      });
      page.on('response', (resp) => {
        let url;
        try { url = new URL(resp.url()); } catch { return; }
        if (!url.pathname.startsWith('/api/')) return;
        const status = resp.status();
        if (status >= 400) active.raw.apiErrors.push({ method: resp.request().method(), path: url.pathname, status });
      });
      page.on('requestfailed', (req) => {
        let url;
        try { url = new URL(req.url()); } catch { return; }
        if (!url.pathname.startsWith('/api/')) return;
        const failure = req.failure()?.errorText || 'request_failed';
        if (/ERR_ABORTED/i.test(failure)) return; // React Query aborts on unmount/navigation
        active.raw.requestFailures.push({ method: req.method(), path: url.pathname, failure });
      });
    },
  };
}

function mergeFinals(finals) {
  const raw = newRawBucket();
  for (const f of finals) {
    raw.pageErrors.push(...f.pageErrors);
    raw.consoleErrors.push(...f.consoleErrors);
    raw.consoleWarnings.push(...f.consoleWarnings);
    raw.apiErrors.push(...f.apiErrors.map((e) => ({ ...e })));
    raw.requestFailures.push(...f.requestFailures.map((e) => ({ ...e })));
  }
  return finalizeBucket(raw, finals.map((f) => f.phase).join(' + '));
}

// ---------------------------------------------------------------------------
// Playwright page helpers
// ---------------------------------------------------------------------------
async function safeGoto(page, url, timeout = 45000) {
  try {
    const resp = await page.goto(url, { waitUntil: 'domcontentloaded', timeout });
    return { status: resp ? resp.status() : null, error: null };
  } catch (e) {
    return { status: null, error: oneLine(String(e?.message || e), 400) };
  }
}

async function settle(page, { idleTimeout = 4000, quietMs = 1000 } = {}) {
  await page.waitForLoadState('domcontentloaded', { timeout: 15000 }).catch(() => {});
  await page.waitForLoadState('networkidle', { timeout: idleTimeout }).catch(() => {});
  if (quietMs > 0) await page.waitForTimeout(quietMs);
}

async function takeShot(page, shotDir, name, screenshots) {
  const fileName = name.endsWith('.png') ? name : `${name}.png`;
  const file = path.join(shotDir, fileName);
  let error = null;
  try {
    await page.screenshot({ path: file, fullPage: false, timeout: 25000, animations: 'disabled' });
  } catch (e) {
    error = oneLine(String(e?.message || e), 240);
  }
  const exists = fs.existsSync(file);
  const entry = {
    name: fileName,
    file: path.relative(REPO_ROOT, file).replaceAll('\\', '/'),
    absolutePath: file,
    exists,
    bytes: exists ? fs.statSync(file).size : 0,
  };
  if (error) entry.error = error;
  screenshots.push(entry);
  return entry;
}

async function measurePage(page) {
  try {
    return await page.evaluate(() => {
      const root = document.getElementById('root');
      const se = document.scrollingElement || document.documentElement;
      const main = document.querySelector('main') || document.body;
      const h1El = main.querySelector('h1') || document.querySelector('h1');
      const bodyText = (document.body.innerText || '').trim();
      const mainText = (main.innerText || '').trim();
      const aside = document.querySelector('aside.sidebar') || document.querySelector('aside[aria-label="主导航"]');
      const sideRect = aside ? aside.getBoundingClientRect() : null;
      const mainRect = main ? main.getBoundingClientRect() : null;
      const sideStyle = aside ? getComputedStyle(aside) : null;
      const sidebarVisible = !!(aside && sideStyle && sideStyle.display !== 'none' && sideStyle.visibility !== 'hidden' && sideRect.width > 0 && sideRect.right > 1);
      const navLinks = Array.from(document.querySelectorAll('aside.sidebar nav a[href], aside[aria-label="主导航"] nav a[href]'))
        .map((a) => ({ href: a.getAttribute('href') || '', text: (a.innerText || '').trim() }));
      const roundRect = (r) => (r ? { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height), left: Math.round(r.left), right: Math.round(r.right) } : null);
      return {
        url: location.href,
        path: location.pathname,
        title: document.title,
        h1: h1El ? (h1El.innerText || '').trim().replace(/\s+/g, ' ') : '',
        textLen: bodyText.length,
        mainTextLen: mainText.length,
        textSample: bodyText.slice(0, 260).replace(/\s+/g, ' '),
        viewportWidth: window.innerWidth,
        viewportHeight: window.innerHeight,
        scrollWidth: se.scrollWidth,
        scrollHeight: se.scrollHeight,
        overflowX: Math.max(0, se.scrollWidth - window.innerWidth),
        rootChildren: root ? root.children.length : 0,
        hasBootScreen: !!document.querySelector('.boot-screen'),
        navLinkCount: navLinks.length,
        navLinks: navLinks.slice(0, 30),
        sidebarVisible,
        sidebarClass: aside ? aside.className : null,
        layout: {
          sidebarRect: roundRect(sideRect),
          mainRect: roundRect(mainRect),
          sidebarOverlapsMain: !!(sidebarVisible && sideRect && mainRect && sideRect.right > mainRect.left + 1 && sideRect.x < mainRect.left),
        },
      };
    });
  } catch (e) {
    return {
      measureError: oneLine(String(e?.message || e), 300),
      url: page.url(), path: '', title: '', h1: '', textLen: 0, mainTextLen: 0, textSample: '',
      viewportWidth: 0, viewportHeight: 0, scrollWidth: 0, scrollHeight: 0, overflowX: 0,
      rootChildren: 0, hasBootScreen: false, navLinkCount: 0, navLinks: [], sidebarVisible: false,
      sidebarClass: null, layout: { sidebarRect: null, mainRect: null, sidebarOverlapsMain: false },
    };
  }
}

function isBlankInfo(info) {
  if (!info || info.measureError) return true;
  if (info.rootChildren === 0) return true;
  if (info.textLen < 15) return true;
  if (info.hasBootScreen && info.mainTextLen < 10) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Public (unauthenticated) page result
// ---------------------------------------------------------------------------
function buildPublicResult({ requestedPath, info, diag, shot, isMobile, extra = {} }) {
  const blank = isBlankInfo(info);
  const overflowOk = info.viewportWidth > 0 && info.scrollWidth <= info.viewportWidth + 2;
  const reasons = [];
  if (diag.pageErrors.length) reasons.push('pageerror');
  if (blank) reasons.push('blank_or_boot');
  if (diag.jsConsoleErrors.length) reasons.push('console_js_error');
  if (isMobile && !overflowOk) reasons.push('horizontal_overflow');
  if (info.measureError) reasons.push('measure_error');
  const result = {
    requestedPath,
    finalUrl: info.url,
    finalPath: info.path,
    redirectedToLogin: info.path === '/login' && requestedPath !== '/login',
    ...extra,
    h1: info.h1,
    textLen: info.textLen,
    mainTextLen: info.mainTextLen,
    textSample: info.textSample,
    blank,
    viewportWidth: info.viewportWidth,
    scrollWidth: info.scrollWidth,
    overflowX: info.overflowX,
    overflowOk,
    checks: {
      noPageErrors: diag.pageErrors.length === 0,
      noJsConsoleErrors: diag.jsConsoleErrors.length === 0,
      noReactWarnings: diag.reactWarnings.length === 0,
      notBlank: !blank,
      noOverflow: isMobile ? overflowOk : null,
    },
    pageErrors: diag.pageErrors,
    consoleErrors: diag.consoleErrors,
    jsConsoleErrors: diag.jsConsoleErrors,
    networkConsoleErrors: diag.networkConsoleErrors,
    consoleWarnings: diag.consoleWarnings,
    reactWarnings: diag.reactWarnings,
    apiErrors: diag.apiErrors,
    requestFailures: diag.requestFailures,
    screenshot: shot.absolutePath,
    screenshotExists: shot.exists,
    passed: reasons.length === 0,
    failureReasons: reasons,
  };
  return result;
}

// ---------------------------------------------------------------------------
// Hosts enrollment wizard interaction
// ---------------------------------------------------------------------------
async function runHostsWizard({ page, cfg, rec, shot }) {
  const res = {
    name: 'hostsEnrollmentWizard',
    attempted: true,
    ok: false,
    failures: [],
    triggerCount: 0,
    opened: false,
    dialogTitle: '',
    hasGenerateTokenStep: false,
    hasEnrollmentSteps: false,
    stepsFound: [],
    filled: { groupSelected: false, note: null },
    screenshotBeforeGenerate: null,
    create: {
      attempted: false,
      skipped: false,
      status: null,
      ok: false,
      prefix: null,
      error: null,
      errorCode: null,
      responseKeys: [],
      expiresAt: null,
      maxUses: null,
      reachedPendingStep: false,
      emptyPendingStateShown: false,
      pendingRows: null,
      pendingQueryErrorShown: false,
      refreshClicked: false,
    },
    closed: false,
    finishPath: null,
    rawTokenRecorded: false,
    pageErrors: [],
    consoleErrors: [],
    jsConsoleErrors: [],
    networkConsoleErrors: [],
    consoleWarnings: [],
    reactWarnings: [],
    apiErrors: [],
    requestFailures: [],
  };
  const finals = [];
  const finish = () => {
    const merged = mergeFinals(finals);
    Object.assign(res, {
      pageErrors: merged.pageErrors,
      consoleErrors: merged.consoleErrors,
      jsConsoleErrors: merged.jsConsoleErrors,
      networkConsoleErrors: merged.networkConsoleErrors,
      consoleWarnings: merged.consoleWarnings,
      reactWarnings: merged.reactWarnings,
      apiErrors: merged.apiErrors,
      requestFailures: merged.requestFailures,
    });
    if (!res.opened) res.failures.push('dialog_not_opened');
    if (res.opened && !res.hasGenerateTokenStep) res.failures.push('generate_token_step_missing');
    if (res.opened && !res.closed) res.failures.push('dialog_not_closed');
    if (merged.pageErrors.length) res.failures.push('pageerror');
    if (merged.jsConsoleErrors.length) res.failures.push('console_js_error');
    res.failures = uniqueStrings(res.failures);
    res.ok = res.opened && res.hasGenerateTokenStep && res.closed && res.failures.length === 0;
    return res;
  };

  // load /hosts
  rec.begin('interaction:hosts-wizard:load');
  await safeGoto(page, `${cfg.baseUrl}/hosts`);
  await settle(page, { idleTimeout: 4500, quietMs: 1000 });
  finals.push(rec.end());

  const triggers = page.getByRole('button', { name: '接入主机', exact: true });
  res.triggerCount = await triggers.count().catch(() => 0);
  if (res.triggerCount === 0) {
    res.failures.push('onboard_button_missing');
    return finish();
  }

  // open wizard
  rec.begin('interaction:hosts-wizard:open');
  let openError = null;
  try {
    await triggers.first().click({ timeout: 8000 });
    await page.locator('[role="dialog"]').last().waitFor({ state: 'visible', timeout: 8000 });
    await page.waitForTimeout(350);
  } catch (e) {
    openError = oneLine(String(e?.message || e), 240);
  }
  finals.push(rec.end());
  if (openError) {
    res.failures.push('open_wizard_failed');
    res.openError = openError;
    return finish();
  }
  const dialog = page.locator('[role="dialog"]').last();
  res.opened = true;
  const step1Text = normalizeWS(await dialog.innerText().catch(() => ''));
  res.dialogTitle = normalizeWS(await dialog.locator('h3').first().innerText().catch(() => ''));
  res.hasGenerateTokenStep = /生成接入令牌/.test(step1Text)
    && /生成接入令牌/.test(await dialog.locator('.auth-steps').innerText({ timeout: 3000 }).catch(() => step1Text));
  res.stepsFound = ['生成接入令牌', '等待并批准主机', '完成'].filter((s) => step1Text.includes(s));
  res.hasEnrollmentSteps = res.stepsFound.length === 3;

  if (!res.hasGenerateTokenStep) {
    res.failures.push('generate_token_step_missing');
    rec.begin('interaction:hosts-wizard:close');
    const cancel = dialog.getByRole('button', { name: '取消' });
    if (await cancel.count()) await cancel.first().click().catch(() => {});
    await page.waitForTimeout(350);
    res.closed = (await page.locator('[role="dialog"]').count()) === 0;
    finals.push(rec.end());
    return finish();
  }

  // fill group / note (step 1); group options come from /host-groups, may be empty
  const groupSelect = dialog.locator('#enroll-group');
  if (await groupSelect.count()) {
    const optionValues = await groupSelect.locator('option').evaluateAll((els) => els.map((el) => el.value)).catch(() => []);
    const firstReal = optionValues.find((v) => v);
    if (firstReal) {
      await groupSelect.selectOption(firstReal).then(() => { res.filled.groupSelected = true; }).catch(() => {});
    }
  }
  const noteInput = dialog.locator('#enroll-note');
  if (await noteInput.count()) {
    await noteInput.fill(E2E_TOKEN_NOTE).then(() => { res.filled.note = E2E_TOKEN_NOTE; }).catch(() => {});
  }
  res.screenshotBeforeGenerate = (await shot(page, 'hosts-wizard')).absolutePath;

  if (!cfg.createToken) {
    res.create.skipped = true;
    rec.begin('interaction:hosts-wizard:close');
    const cancel = dialog.getByRole('button', { name: '取消' });
    if (await cancel.count()) await cancel.first().click().catch(() => {});
    await page.waitForTimeout(350);
    res.closed = (await page.locator('[role="dialog"]').count()) === 0;
    res.finishPath = 'cancel';
    finals.push(rec.end());
    return finish();
  }

  // generate token: real POST /api/v1/enrollment-tokens (raw token never stored)
  res.create.attempted = true;
  rec.begin('interaction:hosts-wizard:create');
  const createBtn = dialog.getByRole('button', { name: '生成接入令牌' });
  let clickError = null;
  // Start waiting for the real POST before clicking; a click may time out on a
  // starved renderer after the request was already dispatched, so the response
  // (not the click) decides the outcome.
  const respPromise = page
    .waitForResponse((r) => {
      try { return new URL(r.url()).pathname === '/api/v1/enrollment-tokens' && r.request().method() === 'POST'; } catch { return false; }
    }, { timeout: 20000 })
    .catch(() => null);
  try {
    await createBtn.click({ timeout: 12000 });
  } catch (e) {
    clickError = oneLine(String(e?.message || e), 400);
  }
  const createResp = await respPromise;
  if (clickError) res.create.clickWarning = clickError;
  if (createResp) {
    res.create.status = createResp.status();
    let body = null;
    try { body = await createResp.json(); } catch { body = null; }
    if (createResp.ok() && body && typeof body === 'object') {
      res.create.ok = true;
      res.create.error = null;
      res.create.errorCode = null;
      // Only non-secret metadata is kept: prefix is explicitly safe to record.
      res.create.prefix = typeof body.prefix === 'string' ? body.prefix : null;
      res.create.responseKeys = Object.keys(body).sort();
      res.create.expiresAt = body.expires_at ?? null;
      res.create.maxUses = body.max_uses ?? null;
    } else {
      const errObj = body && typeof body === 'object' ? (body.error ?? body) : null;
      res.create.errorCode = errObj && typeof errObj.code === 'string' ? errObj.code : null;
      res.create.error = errObj && typeof errObj.message === 'string'
        ? truncate(errObj.message, 200)
        : `HTTP ${res.create.status}`;
    }
  }
  await page.waitForTimeout(700);
  const afterCreateText = normalizeWS(await dialog.innerText().catch(() => ''));
  res.create.reachedPendingStep = res.create.ok && /待批准主机|安装命令/.test(afterCreateText);
  finals.push(rec.end());

  if (res.create.ok && res.create.reachedPendingStep) {
    // step 2: pending list renders while empty (no approve buttons to click)
    rec.begin('interaction:hosts-wizard:pending');
    const pendingText = normalizeWS(await dialog.innerText().catch(() => ''));
    res.create.emptyPendingStateShown = pendingText.includes('尚未收到新的接入请求');
    res.create.pendingRows = await dialog.locator('.drawer-section table tbody tr').count().catch(() => null);
    res.create.pendingQueryErrorShown = /加载失败|请求失败|加载出错|无法获取/.test(pendingText);
    const refreshBtn = dialog.getByRole('button', { name: '立即刷新' });
    if (await refreshBtn.count()) {
      await refreshBtn.first().click().catch(() => {});
      await page.waitForTimeout(900);
      res.create.refreshClicked = true;
    }
    finals.push(rec.end());

    // step 2 -> step 3 -> close
    rec.begin('interaction:hosts-wizard:close');
    const finishBtn1 = dialog.getByRole('button', { name: '完成接入' });
    if (await finishBtn1.count()) {
      await finishBtn1.first().click().catch(() => {});
      await page.waitForTimeout(350);
      const finishBtn2 = dialog.getByRole('button', { name: '完成并刷新' });
      if (await finishBtn2.count()) {
        await finishBtn2.first().click().catch(() => {});
        res.finishPath = 'step2->step3->finish';
      }
    }
    if (!res.finishPath) {
      const closeBtn = dialog.locator('button[aria-label="关闭"]');
      if (await closeBtn.count()) {
        await closeBtn.first().click().catch(() => {});
        res.finishPath = 'close-button';
      }
    }
    await page.waitForTimeout(450);
    res.closed = (await page.locator('[role="dialog"]').count()) === 0;
    finals.push(rec.end());
  } else {
    // failure or unexpected UI: close via cancel / close button
    rec.begin('interaction:hosts-wizard:close');
    const cancel = dialog.getByRole('button', { name: '取消' });
    if (await cancel.count()) {
      await cancel.first().click().catch(() => {});
      res.finishPath = 'cancel';
    } else {
      const closeBtn = dialog.locator('button[aria-label="关闭"]');
      if (await closeBtn.count()) {
        await closeBtn.first().click().catch(() => {});
        res.finishPath = 'close-button';
      }
    }
    await page.waitForTimeout(450);
    res.closed = (await page.locator('[role="dialog"]').count()) === 0;
    finals.push(rec.end());
  }
  return finish();
}

// ---------------------------------------------------------------------------
// Generic role=tab page interaction check (IAM / Alerts / Probes)
// ---------------------------------------------------------------------------
async function runTabCheck({ page, cfg, rec, spec }) {
  // Keep the regexes out of the JSON-serializable result objects.
  const requiredChecks = spec.required.map((r) => ({
    re: r.re,
    out: { key: r.key, description: r.description, found: false, matchedLabel: null },
  }));
  const res = {
    name: spec.name,
    attempted: true,
    ok: false,
    path: spec.path,
    failures: [],
    required: requiredChecks.map((c) => c.out),
    tabLabels: [],
    tabs: [],
    pageErrors: [],
    jsConsoleErrors: [],
    consoleErrors: [],
    reactWarnings: [],
    apiErrors: [],
  };
  const allFinals = [];

  rec.begin(`${spec.phase}:load`);
  await safeGoto(page, `${cfg.baseUrl}${spec.path}`);
  await settle(page, { idleTimeout: 4500, quietMs: 1000 });
  const loadFin = rec.end();
  allFinals.push(loadFin);

  const tabs = await page.evaluate(() =>
    Array.from(document.querySelectorAll('[role="tab"]')).map((el, index) => ({
      index,
      label: (el.innerText || '').replace(/\s+/g, ' ').trim(),
      selected: el.getAttribute('aria-selected') === 'true',
    }))).catch(() => []);
  res.tabLabels = tabs.map((t) => t.label);
  res.loadPath = page.url();
  res.load = {
    h1: await page.locator('main h1').first().innerText().catch(() => ''),
    tabsFound: tabs.length,
    diagnostics: loadFin,
  };

  for (const chk of requiredChecks) {
    const hit = tabs.find((t) => chk.re.test(t.label));
    if (hit) {
      chk.out.found = true;
      chk.out.matchedLabel = hit.label;
    } else {
      res.failures.push(`missing_tab:${chk.out.key}`);
    }
  }
  if (tabs.length === 0) res.failures.push('no_tabs_rendered');

  for (const tab of tabs) {
    rec.begin(`${spec.phase}:tab:${tab.label}`);
    let clickError = null;
    let selected = false;
    let panelTextLen = 0;
    let url = page.url();
    let tabApi = [];
    const loc = page.locator('[role="tab"]').nth(tab.index);
    try {
      // A click that timed out after the tab already switched is still a success,
      // so keep the click error separate and verify aria-selected afterwards.
      try {
        await loc.click({ timeout: 12000 });
      } catch (e) {
        clickError = oneLine(String(e?.message || e), 240);
      }
      await settle(page, { idleTimeout: 3500, quietMs: 800 });
      selected = (await loc.getAttribute('aria-selected').catch(() => 'false')) === 'true';
      if (selected) clickError = null;
      const panel = await page.evaluate(() => {
        const main = document.querySelector('main') || document.body;
        return { textLen: ((main.innerText || '').trim()).length, h1: (document.querySelector('main h1')?.innerText || '').trim() };
      }).catch(() => ({ textLen: 0, h1: '' }));
      panelTextLen = panel.textLen;
      url = page.url();
      tabApi = panel.h1 ? [panel.h1] : [];
    } catch (e) {
      if (!clickError) clickError = oneLine(String(e?.message || e), 240);
    }
    const fin = rec.end();
    allFinals.push(fin);
    res.tabs.push({
      label: tab.label,
      index: tab.index,
      url,
      selected,
      panelTextLen,
      panelH1: tabApi[0] || '',
      clickError,
      passed: !clickError && fin.pageErrors.length === 0 && fin.jsConsoleErrors.length === 0,
      pageErrors: fin.pageErrors,
      jsConsoleErrors: fin.jsConsoleErrors,
      consoleErrors: fin.consoleErrors,
      apiErrors: fin.apiErrors,
    });
    if (clickError) res.failures.push(`tab_click_failed:${tab.label}`);
  }

  const merged = mergeFinals(allFinals);
  Object.assign(res, {
    pageErrors: merged.pageErrors,
    jsConsoleErrors: merged.jsConsoleErrors,
    consoleErrors: merged.consoleErrors,
    reactWarnings: merged.reactWarnings,
    apiErrors: merged.apiErrors,
  });
  if (merged.pageErrors.length || merged.jsConsoleErrors.length) res.failures.push('js_runtime_error');
  res.failures = uniqueStrings(res.failures);
  res.ok = res.required.every((r) => r.found) && res.failures.length === 0 && res.tabs.every((t) => t.passed);
  return res;
}

// ---------------------------------------------------------------------------
// Optional /setup initialization (only when MICROMGR_E2E_ALLOW_SETUP=1)
// ---------------------------------------------------------------------------
async function runSetupInit({ page, cfg, rec }) {
  const token = process.env.MICROMGR_SETUP_TOKEN || '';
  if (!token) return { ok: false, stage: 'setup', alert: 'MICROMGR_E2E_ALLOW_SETUP=1 需要同时提供 MICROMGR_SETUP_TOKEN' };
  rec.begin('auth:setup');
  await safeGoto(page, `${cfg.baseUrl}/setup`);
  try {
    await page.waitForSelector('#setup-token', { state: 'visible', timeout: 10000 });
  } catch {
    return { ok: false, stage: 'setup', alert: '未出现初始化表单（#setup-token）' };
  }
  const readAlert = async () => normalizeWS(await page.locator('[role="alert"]').first().innerText().catch(() => ''));
  await page.fill('#setup-token', token);
  await page.fill('#setup-username', cfg.username);
  await page.fill('#setup-email', process.env.MICROMGR_SETUP_EMAIL || 'admin@microops.local');
  const displayName = process.env.MICROMGR_ADMIN_DISPLAY_NAME || '';
  if (displayName) await page.fill('#setup-display', displayName);
  await page.fill('#setup-password', cfg.password);
  await page.fill('#setup-confirm', cfg.password);
  const initP = page
    .waitForResponse((r) => {
      try { return new URL(r.url()).pathname === '/api/v1/setup/init' && r.request().method() === 'POST'; } catch { return false; }
    }, { timeout: 20000 })
    .catch(() => null);
  await page.locator('form button[type="submit"]').first().click();
  const initResp = await initP;
  if (!initResp || !initResp.ok()) {
    return { ok: false, stage: 'setup:init', status: initResp ? initResp.status() : null, alert: await readAlert() };
  }
  let initData = {};
  try { initData = await initResp.json(); } catch { initData = {}; }
  const newSecret = initData.totp_secret || initData.totp?.secret || initData.secret || '';
  if (!newSecret) return { ok: false, stage: 'setup:init', alert: 'setup/init 响应缺少 TOTP 密钥' };
  try {
    await page.waitForSelector('#setup-totp', { state: 'visible', timeout: 10000 });
  } catch {
    return { ok: false, stage: 'setup:totp', alert: await readAlert() };
  }
  let verified = false;
  let status = null;
  for (let attempt = 0; attempt < 2 && !verified; attempt++) {
    const remaining = 30 - ((Date.now() / 1000) % 30);
    if (attempt === 0 && remaining < 3) await sleep(Math.ceil((remaining + 0.6) * 1000));
    const code = totpCode(newSecret, attempt === 0 ? 0 : -1);
    await page.fill('#setup-totp', code);
    const verifyP = page
      .waitForResponse((r) => {
        try { return new URL(r.url()).pathname === '/api/v1/auth/2fa/verify' && r.request().method() === 'POST'; } catch { return false; }
      }, { timeout: 15000 })
      .catch(() => null);
    await page.locator('form button[type="submit"]').first().click();
    const vr = await verifyP;
    status = vr ? vr.status() : null;
    if (vr && vr.ok()) {
      verified = await page.waitForSelector('.recovery-grid, label.check-line input[type="checkbox"]', { timeout: 10000 }).then(() => true).catch(() => false);
      if (!verified) verified = /保存 10 个恢复码|恢复码/.test(await page.locator('body').innerText().catch(() => ''));
    } else if (!(await page.locator('#setup-totp').count())) {
      break;
    }
  }
  if (!verified) return { ok: false, stage: 'setup:totp', status, alert: await readAlert() };
  // Recovery codes are never read, logged or stored by this suite.
  const ack = page.locator('label.check-line input[type="checkbox"]').first();
  await ack.check({ timeout: 6000 }).catch(() => {});
  const enter = page.getByRole('button', { name: /已保存，进入控制台/ });
  if (await enter.count()) await enter.first().click({ timeout: 8000 }).catch(() => {});
  await page.waitForFunction(() => location.pathname === '/', { timeout: 15000 }).catch(() => {});
  await settle(page, { idleTimeout: 4000, quietMs: 800 });
  return { ok: true, secret: newSecret };
}

// ---------------------------------------------------------------------------
// Report assembly helpers
// ---------------------------------------------------------------------------
function classifyApiStatus(status) {
  if (status === 404) return 'pending_backend_or_missing_route';
  if (status === 501) return 'not_implemented';
  if (status >= 500) return 'backend_error';
  if (status === 401) return 'unauthenticated';
  if (status === 403) return 'forbidden';
  return 'client_error';
}

function collectPendingApi(recorders) {
  const map = new Map();
  const failuresMap = new Map();
  for (const rec of recorders) {
    for (const b of Object.values(rec.buckets)) {
      for (const e of b.apiErrors) {
        const key = `${e.method} ${e.path} ${e.status}`;
        if (!map.has(key)) {
          const classification = classifyApiStatus(e.status);
          map.set(key, {
            method: e.method,
            path: e.path,
            status: e.status,
            classification,
            category: API_CLASS[classification] || classification,
            phases: [],
            occurrences: 0,
          });
        }
        const item = map.get(key);
        item.occurrences += e.occurrences || 1;
        const phase = e.phase || b.phase;
        if (phase && !item.phases.includes(phase)) item.phases.push(phase);
      }
      for (const f of b.requestFailures) {
        const key = `${f.method} ${f.path} ${f.failure}`;
        if (!failuresMap.has(key)) failuresMap.set(key, { method: f.method, path: f.path, failure: f.failure, phases: [], occurrences: 0 });
        const item = failuresMap.get(key);
        item.occurrences += f.occurrences || 1;
        if (b.phase && !item.phases.includes(b.phase)) item.phases.push(b.phase);
      }
    }
  }
  const api = [...map.values()].sort((a, b) => a.status - b.status || a.path.localeCompare(b.path));
  for (const item of api) {
    // AuthProvider probes GET /me on unauthenticated public pages; its 401 is expected.
    if (item.method === 'GET' && item.path === '/api/v1/me' && item.status === 401
      && item.phases.length > 0 && item.phases.every((p) => p.startsWith('public:'))) {
      item.expected = true;
      item.note = '未登录公开页上的预期会话探测（AuthProvider 静默 /me，401 属正常）';
    }
  }
  return { api, networkFailures: [...failuresMap.values()] };
}

function buildFindings(report, recorders, pending) {
  const defects = [];
  for (const r of report.routes) {
    if (!r.passed) {
      defects.push({
        type: 'route_failed',
        target: r.path,
        reasons: r.failureReasons,
        detail: r.pageErrors[0] || r.navigationError || (r.redirectedToLogin ? '被重定向到 /login' : r.blank ? '页面空白/仍停留在启动屏' : ''),
      });
    }
  }
  for (const [key, p] of Object.entries(report.publicPages)) {
    if (p && !p.passed) {
      defects.push({
        type: 'public_page_failed',
        target: key,
        reasons: p.failureReasons,
        detail: p.pageErrors[0] || (p.overflowX > 2 ? `horizontal overflow: scrollWidth=${p.scrollWidth} > innerWidth=${p.viewportWidth}` : ''),
      });
    }
  }
  for (const inter of Object.values(report.interactions)) {
    if (inter && inter.attempted && !inter.ok) {
      defects.push({
        type: 'interaction_failed',
        target: inter.name,
        reasons: inter.failures || [],
        detail: inter.pageErrors?.[0] || inter.openError || '',
      });
    }
  }
  const ruleViolations = [];
  for (const [name, rule] of Object.entries(report.rules)) {
    if (rule && rule.passed === false) {
      let detail = '';
      if (Array.isArray(rule.violations)) detail = `${rule.violations.length} 个: ` + rule.violations.map((v) => `[${v.tag}${v.visible ? '' : ',hidden'}] "${v.text}"${v.href ? ` → ${v.href}` : ''}`).join('; ');
      else if (rule.count !== undefined) detail = `count=${rule.count}`;
      ruleViolations.push({ name, detail: truncate(detail, 600), rule });
    }
  }
  const consoleJsErrors = [];
  const reactWarnings = [];
  for (const rec of recorders) {
    for (const b of Object.values(rec.buckets)) {
      if (b.jsConsoleErrors.length) consoleJsErrors.push({ phase: b.phase, errors: b.jsConsoleErrors });
      if (b.reactWarnings.length) reactWarnings.push({ phase: b.phase, warnings: b.reactWarnings });
    }
  }
  const uiLayoutIssues = [];
  for (const r of report.routes) {
    if (r.measureError) continue;
    if (r.overflowX > 2) uiLayoutIssues.push({ type: 'horizontal_overflow', target: `route:${r.path}`, detail: `scrollWidth=${r.scrollWidth}, innerWidth=${r.viewportWidth}, overflowX=${r.overflowX}` });
    if (r.layout?.sidebarOverlapsMain) uiLayoutIssues.push({ type: 'sidebar_overlap', target: `route:${r.path}`, detail: JSON.stringify({ sidebar: r.layout.sidebarRect, main: r.layout.mainRect }) });
  }
  for (const [key, p] of Object.entries(report.publicPages)) {
    if (p && p.overflowX > 2) uiLayoutIssues.push({ type: 'horizontal_overflow', target: `public:${key}`, detail: `scrollWidth=${p.scrollWidth}, innerWidth=${p.viewportWidth}, overflowX=${p.overflowX}` });
  }
  if (report.mobile.dashboard && !report.mobile.dashboard.skipped && report.mobile.dashboard.overflowX > 2) {
    uiLayoutIssues.push({ type: 'horizontal_overflow', target: 'mobile:dashboard', detail: `scrollWidth=${report.mobile.dashboard.scrollWidth}, innerWidth=${report.mobile.dashboard.viewportWidth}, overflowX=${report.mobile.dashboard.overflowX}` });
  }
  return {
    frontendRuntimeDefects: defects,
    ruleViolations,
    consoleJsErrors,
    reactWarnings,
    uiLayoutIssues,
    apiPendingOrErrors: pending.api.filter((e) => e.status === 404 || e.status === 501),
    backendErrors: pending.api.filter((e) => e.status >= 500 && e.status !== 501),
    apiAuthOrClientErrors: pending.api.filter((e) => e.status < 500 && e.status !== 404),
    networkRequestFailures: pending.networkFailures,
    notes: [
      'API 4xx/5xx 响应单独记入 apiErrors / pendingApi；浏览器自动打印的 “Failed to load resource” console error 归入 networkConsoleErrors，不视为前端 JS 异常。',
      'pass/fail 规则：路由无 pageerror、非空白/启动屏、最终路径与预期一致；公开页无 pageerror、无 JS console error、非空白，移动端额外要求无横向溢出；交互要求预期 UI 渲染/可点击且无 JS 运行时异常。',
      'React 警告与普通 console warning 作为非致命项记录在 reactWarnings / consoleWarnings。',
    ],
  };
}

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------
export async function runSmoke(options = {}) {
  const startedAt = Date.now();
  const log = typeof options.log === 'function' ? options.log : () => {};
  const cfg = {
    baseUrl: normalizeUrl(options.url || process.env.MICROMGR_URL || DEFAULT_URL),
    username: process.env.MICROMGR_ADMIN_USER || DEFAULT_USER,
    password: process.env.MICROMGR_ADMIN_PASSWORD || DEFAULT_PASSWORD,
    shotDir: path.resolve(REPO_ROOT, options.shots || process.env.SHOT_DIR || '.tmp/e2e-shots'),
    reportPath: null,
    totpSecret: '',
    totpSource: 'none',
    headed: !!options.headed || process.env.MICROMGR_E2E_HEADED === '1',
    channel: process.env.MICROMGR_BROWSER_CHANNEL || 'chromium',
    executablePath: process.env.MICROMGR_BROWSER_EXE || undefined,
    launchTimeoutMs: intFromEnv('MICROMGR_E2E_LAUNCH_TIMEOUT_MS', 240000),
    routeIdleTimeoutMs: intFromEnv('MICROMGR_E2E_IDLE_TIMEOUT_MS', 4500),
    routeQuietMs: intFromEnv('MICROMGR_E2E_QUIET_MS', 1000),
    createToken: process.env.MICROMGR_E2E_CREATE_TOKEN !== '0',
    allowSetup: process.env.MICROMGR_E2E_ALLOW_SETUP === '1',
  };
  cfg.reportPath = path.resolve(REPO_ROOT, options.report || process.env.E2E_REPORT || path.join(cfg.shotDir, 'e2e-report.json'));

  // TOTP secret: env first, then local .tmp/dev-session.json (local default only).
  if (process.env.MICROMGR_TOTP_SECRET) {
    cfg.totpSecret = process.env.MICROMGR_TOTP_SECRET.trim();
    cfg.totpSource = 'env';
  } else {
    const devFile = path.join(REPO_ROOT, '.tmp', 'dev-session.json');
    if (fs.existsSync(devFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(devFile, 'utf8').replace(/^\uFEFF/, ''));
        if (typeof parsed.totp_secret === 'string' && parsed.totp_secret.trim()) {
          cfg.totpSecret = parsed.totp_secret.trim();
          cfg.totpSource = '.tmp/dev-session.json';
        }
      } catch {
        cfg.totpSource = 'unreadable:.tmp/dev-session.json';
      }
    }
  }

  fs.mkdirSync(cfg.shotDir, { recursive: true });
  fs.mkdirSync(path.dirname(cfg.reportPath), { recursive: true });
  const screenshots = [];
  const shot = (page, name) => takeShot(page, cfg.shotDir, name, screenshots);

  const report = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    durationMs: 0,
    targetUrl: cfg.baseUrl,
    viewport: DESKTOP_VIEWPORT,
    mobileViewport: MOBILE_VIEWPORT,
    environment: {
      platform: process.platform,
      node: process.version,
      channel: cfg.channel || null,
      executablePathOverride: cfg.executablePath ? 'set' : null,
      launchTimeoutMs: cfg.launchTimeoutMs,
      createToken: cfg.createToken,
      allowSetup: cfg.allowSetup,
    },
    preflight: null,
    browser: null,
    auth: {
      attempted: false,
      ok: false,
      viaSetup: false,
      totpSource: cfg.totpSource,
      initialized: null,
      setupStatusHttp: null,
      steps: [],
      failure: null,
      user: null,
      meStatus: null,
      storageStateSaved: false,
      diagnostics: null,
    },
    publicPages: {},
    routes: [],
    navigation: {},
    rules: {},
    interactions: {
      hostsWizard: { name: 'hostsEnrollmentWizard', attempted: false, ok: false },
      iamTabs: { name: 'iamTabs', attempted: false, ok: false },
      alertsTabs: { name: 'alertsTabs', attempted: false, ok: false },
      probesTabs: { name: 'probesTabs', attempted: false, ok: false },
    },
    mobile: { login: null, setup: null, dashboard: null },
    screenshots,
    summary: {},
    findings: {},
    fatal: null,
  };

  let browser = null;
  let tempStateDir = null;
  let storageStatePath = null;
  const desktopRec = createRecorder();
  const mobileRec = createRecorder();

  try {
    // Preflight reachability (informational only).
    try {
      const r = await fetch(`${cfg.baseUrl}/login`, { signal: AbortSignal.timeout(8000), redirect: 'manual' });
      report.preflight = { reachable: r.status > 0 && r.status < 500, status: r.status };
      await r.body?.cancel().catch(() => {});
    } catch (e) {
      report.preflight = { reachable: false, status: null, error: oneLine(String(e?.cause?.code || e?.message || e), 160) };
    }

    // Launch bundled Chromium. Full "chromium" channel is preferred so the new
    // headless implementation is used; on this host first launch can take >60s.
    const launchArgs = [
      '--no-sandbox', '--disable-gpu', '--no-first-run', '--disable-extensions',
      '--disable-background-networking', '--disable-crash-reporter', '--disable-breakpad', '--disable-dev-shm-usage',
    ];
    const launchOptions = { headless: !cfg.headed, timeout: cfg.launchTimeoutMs, args: launchArgs };
    if (cfg.executablePath) launchOptions.executablePath = cfg.executablePath;
    else if (cfg.channel) launchOptions.channel = cfg.channel;
    log(`launching Chromium (channel=${cfg.executablePath ? 'custom-exe' : cfg.channel}, timeout=${cfg.launchTimeoutMs}ms)...`);
    const tLaunch = Date.now();
    browser = await chromium.launch(launchOptions);
    report.browser = { version: browser.version(), launchMs: Date.now() - tLaunch };
    log(`browser ready (${report.browser.version}) in ${report.browser.launchMs}ms`);

    // -----------------------------------------------------------------------
    // Desktop context: public /setup + /login, then authentication
    // -----------------------------------------------------------------------
    const desktopCtx = await browser.newContext({
      viewport: DESKTOP_VIEWPORT, locale: 'zh-CN', deviceScaleFactor: 1, ignoreHTTPSErrors: true,
    });
    const page = await desktopCtx.newPage();
    page.setDefaultTimeout(15000);
    page.setDefaultNavigationTimeout(45000);
    desktopRec.attach(page);

    // setup status
    let setupStatus = null;
    try {
      const sr = await desktopCtx.request.get(`${cfg.baseUrl}/api/v1/setup/status`, { timeout: 15000 });
      report.auth.setupStatusHttp = sr.status();
      if (sr.ok()) {
        const body = await sr.json().catch(() => null);
        if (body && typeof body === 'object') {
          setupStatus = { initialized: typeof body.initialized === 'boolean' ? body.initialized : null };
        }
      }
    } catch (e) {
      report.auth.setupStatusError = oneLine(String(e?.message || e), 160);
    }
    const initialized = setupStatus ? setupStatus.initialized : null;
    report.auth.initialized = initialized;

    // public: /setup desktop (redirects to /login when already initialized)
    desktopRec.begin('public:setup:desktop');
    await safeGoto(page, `${cfg.baseUrl}/setup`);
    await settle(page, { idleTimeout: 4000, quietMs: 1200 });
    let info = await measurePage(page);
    let shotEntry = await shot(page, 'setup-desktop');
    let diag = desktopRec.end();
    report.publicPages.setupDesktop = buildPublicResult({
      requestedPath: '/setup', info, diag, shot: shotEntry, isMobile: false,
      extra: { initialized, note: initialized === true ? '系统已初始化，/setup 预期重定向到 /login（实际见 finalPath）' : initialized === false ? '系统未初始化，显示初始化表单' : '未能读取 setup/status.initialized，按重定向/表单实际渲染记录' },
    });
    log(`public /setup @1440 -> ${info.path || '?'} (${report.publicPages.setupDesktop.passed ? 'ok' : 'FAIL'})`);

    // public: /login desktop
    desktopRec.begin('public:login:desktop');
    await safeGoto(page, `${cfg.baseUrl}/login`);
    await settle(page, { idleTimeout: 4000, quietMs: 1000 });
    info = await measurePage(page);
    shotEntry = await shot(page, 'login');
    diag = desktopRec.end();
    report.publicPages.loginDesktop = buildPublicResult({
      requestedPath: '/login', info, diag, shot: shotEntry, isMobile: false,
      extra: { initialized },
    });
    log(`public /login @1440 (${report.publicPages.loginDesktop.passed ? 'ok' : 'FAIL'})`);

    // -----------------------------------------------------------------------
    // Mobile (unauthenticated) context: /setup and /login at 390x844
    // -----------------------------------------------------------------------
    const mobileAnonCtx = await browser.newContext({
      viewport: MOBILE_VIEWPORT, screen: MOBILE_VIEWPORT, isMobile: true, hasTouch: true, deviceScaleFactor: 1,
      locale: 'zh-CN', ignoreHTTPSErrors: true,
    });
    const mAnonPage = await mobileAnonCtx.newPage();
    mAnonPage.setDefaultTimeout(15000);
    mAnonPage.setDefaultNavigationTimeout(45000);
    mobileRec.attach(mAnonPage);

    mobileRec.begin('public:setup:mobile');
    await safeGoto(mAnonPage, `${cfg.baseUrl}/setup`);
    await settle(mAnonPage, { idleTimeout: 4000, quietMs: 1200 });
    let mInfo = await measurePage(mAnonPage);
    let mShot = await shot(mAnonPage, 'mobile-setup');
    let mDiag = mobileRec.end();
    report.publicPages.setupMobile = buildPublicResult({
      requestedPath: '/setup', info: mInfo, diag: mDiag, shot: mShot, isMobile: true,
      extra: { initialized, note: initialized === true ? '系统已初始化，/setup 预期重定向到 /login（实际见 finalPath）' : initialized === false ? '系统未初始化，显示初始化表单' : '未能读取 setup/status.initialized，按重定向/表单实际渲染记录' },
    });
    report.mobile.setup = report.publicPages.setupMobile;
    log(`public /setup @390 -> ${mInfo.path || '?'} overflow=${mInfo.overflowX}px (${report.publicPages.setupMobile.passed ? 'ok' : 'FAIL'})`);

    mobileRec.begin('public:login:mobile');
    await safeGoto(mAnonPage, `${cfg.baseUrl}/login`);
    await settle(mAnonPage, { idleTimeout: 4000, quietMs: 1000 });
    mInfo = await measurePage(mAnonPage);
    mShot = await shot(mAnonPage, 'mobile-login');
    mDiag = mobileRec.end();
    report.publicPages.loginMobile = buildPublicResult({
      requestedPath: '/login', info: mInfo, diag: mDiag, shot: mShot, isMobile: true,
      extra: { initialized },
    });
    report.mobile.login = report.publicPages.loginMobile;
    log(`public /login @390 overflow=${mInfo.overflowX}px (${report.publicPages.loginMobile.passed ? 'ok' : 'FAIL'})`);

    await mobileAnonCtx.close();

    // -----------------------------------------------------------------------
    // Authentication: password + TOTP (or optional /setup when configured)
    // -----------------------------------------------------------------------
    const auth = report.auth;
    const authFinals = [];
    let authenticated = false;

    const isSetupRequired = initialized === false;

    if (isSetupRequired) {
      if (cfg.allowSetup) {
        log('setup required -> running optional /setup flow (MICROMGR_E2E_ALLOW_SETUP=1)');
        const r = await runSetupInit({ page, cfg, rec: desktopRec });
        if (r.ok) {
          authenticated = true;
          auth.viaSetup = true;
          auth.attempted = true;
          auth.ok = true;
        } else {
          auth.attempted = true;
          auth.failure = { stage: r.stage, status: r.status ?? null, alert: r.alert || null };
          await shot(page, 'login-failed');
        }
      } else {
        auth.failure = {
          stage: 'setup_required',
          alert: '系统尚未初始化（setup/status.initialized=false）。可设置 MICROMGR_E2E_ALLOW_SETUP=1 与 MICROMGR_SETUP_TOKEN 让脚本执行 /setup 初始化，或先手工完成初始化。',
        };
        await shot(page, 'login-failed');
      }
    } else if (!cfg.totpSecret || cfg.totpSource === 'none' || cfg.totpSource.startsWith('unreadable')) {
      auth.failure = {
        stage: 'config',
        alert: '缺少 TOTP secret：请设置 MICROMGR_TOTP_SECRET 或确保 .tmp/dev-session.json 可读且包含 totp_secret。',
      };
      await shot(page, 'login-failed');
    } else {
      auth.attempted = true;
      log(`login as "${cfg.username}" (TOTP source: ${cfg.totpSource})...`);

      // --- password step ---
      desktopRec.begin('auth:password');
      let passwordStepError = null;
      const readAlert = async () => normalizeWS(await page.locator('.auth-alert[role="alert"], [role="alert"]').first().innerText().catch(() => ''));
      try {
        await page.waitForSelector('#login-username', { state: 'visible', timeout: 10000 });
        await page.fill('#login-username', cfg.username);
        await page.fill('#login-password', cfg.password);
        const loginP = page
          .waitForResponse((r) => {
            try { return new URL(r.url()).pathname === '/api/v1/auth/login' && r.request().method() === 'POST'; } catch { return false; }
          }, { timeout: 15000 })
          .catch(() => null);
        // A submit click can legitimately time out on a starved renderer or when
        // React swaps/disables the form while the POST is already in flight, so
        // the request/response and resulting UI decide the outcome, not the click.
        let submitClickWarning = null;
        try {
          await page.locator('form button[type="submit"]').first().click({ timeout: 12000 });
        } catch (e) {
          submitClickWarning = oneLine(String(e?.message || e), 500);
        }
        const loginResp = await loginP;
        const loginStatus = loginResp ? loginResp.status() : null;
        auth.steps.push({ step: 'password', status: loginStatus, ok: !!(loginResp && loginResp.ok()), clickWarning: submitClickWarning || undefined });
        if (!loginResp) {
          const appAlert = await readAlert();
          auth.failure = {
            stage: 'password',
            status: null,
            alert: appAlert || submitClickWarning || '未收到 POST /api/v1/auth/login 响应',
          };
        } else {
          const outcome = await Promise.race([
            page.waitForSelector('#login-totp', { state: 'visible', timeout: 10000 }).then(() => 'totp').catch(() => null),
            page.waitForSelector('.auth-alert[role="alert"]', { state: 'visible', timeout: 10000 }).then(() => 'alert').catch(() => null),
          ]);
          if (outcome !== 'totp') {
            const appAlert = await readAlert();
            auth.failure = {
              stage: 'password',
              status: loginStatus,
              alert: appAlert || submitClickWarning || '密码校验后未进入 TOTP 步骤',
            };
          }
        }
      } catch (e) {
        passwordStepError = oneLine(String(e?.message || e), 260);
        auth.failure = { stage: 'password', status: null, alert: passwordStepError };
      }
      authFinals.push(desktopRec.end());

      // --- TOTP step ---
      if (!auth.failure) {
        desktopRec.begin('auth:totp');
        let verified = false;
        let lastStatus = null;
        let lastAlert = '';
        for (let attempt = 0; attempt < 2 && !verified; attempt++) {
          const remaining = 30 - ((Date.now() / 1000) % 30);
          if (attempt === 0 && remaining < 3) await sleep(Math.ceil((remaining + 0.6) * 1000));
          const offset = attempt === 0 ? 0 : -1;
          let code;
          try {
            code = totpCode(cfg.totpSecret, offset);
          } catch {
            auth.failure = { stage: 'totp', status: null, alert: 'TOTP secret 不是有效的 Base32 字符串' };
            break;
          }
          try {
            await page.fill('#login-totp', code);
            const verifyP = page
              .waitForResponse((r) => {
                try { return new URL(r.url()).pathname === '/api/v1/auth/2fa/verify' && r.request().method() === 'POST'; } catch { return false; }
              }, { timeout: 15000 })
              .catch(() => null);
            let totpClickWarning = null;
            try {
              await page.locator('form button[type="submit"]').first().click({ timeout: 12000 });
            } catch (e) {
              totpClickWarning = oneLine(String(e?.message || e), 500);
            }
            const vresp = await verifyP;
            lastStatus = vresp ? vresp.status() : null;
            const okStatus = !!(vresp && vresp.ok());
            auth.steps.push({ step: 'totp', attempt: attempt + 1, windowOffset: offset, status: lastStatus, ok: okStatus, clickWarning: totpClickWarning || undefined });
            if (!vresp) {
              lastAlert = (await readAlert()) || totpClickWarning || '未收到 POST /api/v1/auth/2fa/verify 响应';
              break;
            }
            const leftLogin = await page
              .waitForFunction(() => !location.pathname.startsWith('/login'), { timeout: okStatus ? 20000 : 2500 })
              .then(() => true)
              .catch(() => false);
            if (leftLogin) {
              verified = true;
              break;
            }
            lastAlert = (await readAlert()) || totpClickWarning || '';
            if (!(await page.locator('#login-totp').count())) break; // bounced back to credentials
            if (lastStatus && lastStatus >= 500) break;
            await page.waitForTimeout(300);
          } catch (e) {
            lastAlert = oneLine(String(e?.message || e), 260);
            break;
          }
        }
        if (verified) {
          authenticated = true;
          auth.ok = true;
          await page.waitForSelector('aside.sidebar', { state: 'visible', timeout: 15000 }).catch(() => {});
          await settle(page, { idleTimeout: 4000, quietMs: 800 });
          auth.finalUrl = page.url();
        } else if (!auth.failure) {
          auth.failure = { stage: 'totp', status: lastStatus, alert: lastAlert || 'TOTP 校验未通过' };
        }
        authFinals.push(desktopRec.end());
      }

      auth.diagnostics = mergeFinals(authFinals);
      if (!authenticated) {
        await shot(page, 'login-failed');
        log(`login FAILED at stage=${auth.failure?.stage}: ${truncate(auth.failure?.alert || '', 160)}`);
      }
    }

    if (authenticated) {
      // /me + storageState (temp dir, never committed)
      try {
        const meResp = await desktopCtx.request.get(`${cfg.baseUrl}/api/v1/me`, { timeout: 15000 });
        auth.meStatus = meResp.status();
        if (meResp.ok()) {
          const me = await meResp.json();
          // MeResponse is { user, permissions, csrf_token, auth_type }; tolerate flat shapes too.
          const u = me && typeof me === 'object' && me.user && typeof me.user === 'object' ? me.user : me;
          auth.user = {
            id: u?.id ?? null,
            username: u?.username ?? null,
            role: u?.role ?? null,
            display_name: u?.display_name ?? null,
            totp_enabled: u?.totp_enabled ?? null,
          };
          auth.me = {
            auth_type: typeof me?.auth_type === 'string' ? me.auth_type : null,
            permissionsCount: Array.isArray(me?.permissions) ? me.permissions.length : null,
            permissionsAll: Array.isArray(me?.permissions) && me.permissions.includes('*'),
          };
        }
      } catch (e) {
        auth.meError = oneLine(String(e?.message || e), 160);
      }
      try {
        tempStateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'microops-e2e-'));
        storageStatePath = path.join(tempStateDir, 'storage-state.json');
        await desktopCtx.storageState({ path: storageStatePath });
        auth.storageStateSaved = fs.existsSync(storageStatePath);
      } catch (e) {
        auth.storageStateError = oneLine(String(e?.message || e), 160);
      }
      log(`login OK (role=${auth.user?.role ?? '?'}, me=${auth.meStatus}, storageState=${auth.storageStateSaved})`);

      // ---------------------------------------------------------------------
      // Route smoke (desktop, authenticated)
      // ---------------------------------------------------------------------
      for (const route of ROUTES) {
        desktopRec.begin(`route:${route.path}`);
        const nav = await safeGoto(page, `${cfg.baseUrl}${route.path}`);
        await settle(page, { idleTimeout: cfg.routeIdleTimeoutMs, quietMs: cfg.routeQuietMs });
        const rInfo = await measurePage(page);
        const rShot = await shot(page, route.slug);

        let onboardingButtons = null;
        if (route.path === '/') {
          onboardingButtons = await page.evaluate(() => {
            const main = document.querySelector('main') || document.body;
            const nodes = Array.from(main.querySelectorAll('button, a, [role="button"]'));
            const out = [];
            for (const el of nodes) {
              const txt = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
              if (/接入主机|接入第一台主机/.test(txt)) {
                const rect = el.getBoundingClientRect();
                const cs = getComputedStyle(el);
                out.push({
                  tag: el.tagName.toLowerCase(),
                  text: txt.slice(0, 80),
                  href: el.getAttribute('href') || '',
                  visible: rect.width > 0 && rect.height > 0 && cs.display !== 'none' && cs.visibility !== 'hidden',
                });
              }
            }
            return out;
          }).catch(() => null);
        }
        const rDiag = desktopRec.end();
        const reasons = [];
        if (nav.error) reasons.push('navigation_error');
        if (rInfo.measureError) reasons.push('measure_error');
        const finalPath = rInfo.path || '';
        if (finalPath !== route.path) reasons.push(finalPath === '/login' ? 'redirected_to_login' : `unexpected_path:${finalPath || '?'}`);
        if (rDiag.pageErrors.length) reasons.push('pageerror');
        const blank = isBlankInfo(rInfo);
        if (blank) reasons.push('blank_or_boot');

        report.routes.push({
          path: route.path,
          slug: route.slug,
          label: route.label,
          requestedUrl: `${cfg.baseUrl}${route.path}`,
          finalUrl: rInfo.url,
          finalPath,
          httpStatus: nav.status,
          navigationError: nav.error,
          h1: rInfo.h1,
          title: rInfo.title,
          textLen: rInfo.textLen,
          mainTextLen: rInfo.mainTextLen,
          textSample: rInfo.textSample,
          blank,
          redirectedToLogin: finalPath === '/login' && route.path !== '/login',
          pageErrors: rDiag.pageErrors,
          consoleErrors: rDiag.consoleErrors,
          jsConsoleErrors: rDiag.jsConsoleErrors,
          networkConsoleErrors: rDiag.networkConsoleErrors,
          consoleWarnings: rDiag.consoleWarnings,
          reactWarnings: rDiag.reactWarnings,
          apiErrors: rDiag.apiErrors,
          requestFailures: rDiag.requestFailures,
          overflowX: rInfo.overflowX,
          scrollWidth: rInfo.scrollWidth,
          viewportWidth: rInfo.viewportWidth,
          sidebarVisible: rInfo.sidebarVisible,
          layout: rInfo.layout,
          screenshot: rShot.absolutePath,
          screenshotRelative: rShot.file,
          screenshotExists: rShot.exists,
          passed: reasons.length === 0,
          failureReasons: reasons,
        });

        if (route.path === '/') {
          // Rule: sidebar nav links >= 15
          report.rules.sidebarLinksAtLeast15 = {
            name: 'sidebarLinksAtLeast15',
            description: '侧栏导航链接数量 ≥ 15',
            passed: rInfo.navLinkCount >= 15,
            count: rInfo.navLinkCount,
            links: rInfo.navLinks,
          };
          // Rule: dashboard must not contain an "接入主机" button/link
          const violationList = Array.isArray(onboardingButtons) ? onboardingButtons : [];
          report.rules.dashboardNoOnboardButton = {
            name: 'dashboardNoOnboardButton',
            description: '总览（/）主内容区不得出现“接入主机/接入第一台主机”按钮或链接',
            passed: Array.isArray(onboardingButtons) && violationList.length === 0,
            evaluationError: onboardingButtons === null ? 'evaluate_failed' : null,
            violationCount: violationList.length,
            violations: violationList,
          };
        }
        log(`route ${route.path.padEnd(10)} -> ${finalPath.padEnd(10)} h1="${truncate(rInfo.h1, 28)}" textLen=${rInfo.textLen} apiErr=${rDiag.apiErrors.length} pageErr=${rDiag.pageErrors.length} ${reasons.length === 0 ? 'ok' : 'FAIL(' + reasons.join(',') + ')'}`);
      }

      // ---------------------------------------------------------------------
      // Key interactions
      // ---------------------------------------------------------------------
      log('interaction: /iam tabs');
      report.interactions.iamTabs = await runTabCheck({
        page, cfg, rec: desktopRec,
        spec: {
          name: 'iamTabs', phase: 'interaction:iam', path: '/iam',
          required: [
            { key: 'users', re: /用户/, description: '用户 Tab' },
            { key: 'roles', re: /角色/, description: '角色/角色与权限 Tab' },
            { key: 'tokens', re: /token/i, description: 'API Token Tab' },
          ],
        },
      });
      log(`interaction iamTabs -> ${report.interactions.iamTabs.ok ? 'ok' : 'FAIL'} tabs=[${report.interactions.iamTabs.tabLabels.join(' | ')}]`);

      log('interaction: /alerts tabs');
      report.interactions.alertsTabs = await runTabCheck({
        page, cfg, rec: desktopRec,
        spec: {
          name: 'alertsTabs', phase: 'interaction:alerts', path: '/alerts',
          required: [
            { key: 'current', re: /当前/, description: '当前告警 Tab' },
            { key: 'history', re: /历史/, description: '历史告警 Tab' },
            { key: 'rules', re: /规则/, description: '规则 Tab' },
            { key: 'silences', re: /静默/, description: '静默 Tab' },
            { key: 'channels', re: /渠道/, description: '通知渠道 Tab' },
          ],
        },
      });
      log(`interaction alertsTabs -> ${report.interactions.alertsTabs.ok ? 'ok' : 'FAIL'} tabs=[${report.interactions.alertsTabs.tabLabels.join(' | ')}]`);

      log('interaction: /probes tabs');
      report.interactions.probesTabs = await runTabCheck({
        page, cfg, rec: desktopRec,
        spec: {
          name: 'probesTabs', phase: 'interaction:probes', path: '/probes',
          required: [
            { key: 'probes', re: /探针/, description: '探针 Tab' },
            { key: 'certs', re: /证书/, description: '证书 Tab' },
          ],
        },
      });
      log(`interaction probesTabs -> ${report.interactions.probesTabs.ok ? 'ok' : 'FAIL'} tabs=[${report.interactions.probesTabs.tabLabels.join(' | ')}]`);

      log('interaction: /hosts enrollment wizard');
      report.interactions.hostsWizard = await runHostsWizard({ page, cfg, rec: desktopRec, shot });
      log(`interaction hostsWizard -> ${report.interactions.hostsWizard.ok ? 'ok' : 'FAIL'} open=${report.interactions.hostsWizard.opened} create=${report.interactions.hostsWizard.create.status ?? 'n/a'} prefix=${report.interactions.hostsWizard.create.prefix ?? 'n/a'} closed=${report.interactions.hostsWizard.closed}`);

      // ---------------------------------------------------------------------
      // Mobile authenticated: dashboard at 390x844 + off-canvas nav
      // ---------------------------------------------------------------------
      if (storageStatePath) {
        log('mobile / @390 (authenticated)...');
        const mobileAuthCtx = await browser.newContext({
          viewport: MOBILE_VIEWPORT, screen: MOBILE_VIEWPORT, isMobile: true, hasTouch: true, deviceScaleFactor: 1,
          locale: 'zh-CN', ignoreHTTPSErrors: true, storageState: storageStatePath,
        });
        const mAuthPage = await mobileAuthCtx.newPage();
        mAuthPage.setDefaultTimeout(15000);
        mAuthPage.setDefaultNavigationTimeout(45000);
        mobileRec.attach(mAuthPage);

        mobileRec.begin('mobile:dashboard');
        const mNav = await safeGoto(mAuthPage, `${cfg.baseUrl}/`);
        await settle(mAuthPage, { idleTimeout: 4500, quietMs: 1200 });
        const dInfo = await measurePage(mAuthPage);
        const dShot = await shot(mAuthPage, 'mobile-dashboard');
        const dDiag = mobileRec.end();

        mobileRec.begin('mobile:dashboard:nav');
        let navOpened = false;
        let navLinksOpen = 0;
        let navClosed = false;
        let navError = null;
        try {
          const menuBtn = mAuthPage.locator('button[aria-label="打开导航菜单"]').first();
          if (await menuBtn.count()) {
            await menuBtn.click({ timeout: 6000 });
            await mAuthPage.waitForTimeout(550);
            navOpened = await mAuthPage.evaluate(() => !!document.querySelector('aside.sidebar.open'));
            navLinksOpen = await mAuthPage.locator('aside.sidebar nav a[href]').count();
            await shot(mAuthPage, 'mobile-dashboard-nav');
            const overlay = mAuthPage.locator('.mobile-overlay.show').first();
            if (await overlay.count()) await overlay.click({ position: { x: 370, y: 420 }, timeout: 4000 }).catch(() => {});
            else await mAuthPage.keyboard.press('Escape').catch(() => {});
            await mAuthPage.waitForTimeout(400);
            navClosed = await mAuthPage.evaluate(() => !document.querySelector('aside.sidebar.open'));
          } else {
            navError = 'menu_button_missing';
          }
        } catch (e) {
          navError = oneLine(String(e?.message || e), 240);
        }
        const nDiag = mobileRec.end();

        const dBlank = isBlankInfo(dInfo);
        const overflowOk = dInfo.viewportWidth > 0 && dInfo.scrollWidth <= dInfo.viewportWidth + 2;
        const dReasons = [];
        if (mNav.error) dReasons.push('navigation_error');
        if (dInfo.measureError) dReasons.push('measure_error');
        if (dInfo.path !== '/') dReasons.push(dInfo.path === '/login' ? 'redirected_to_login' : `unexpected_path:${dInfo.path || '?'}`);
        if (dDiag.pageErrors.length) dReasons.push('pageerror');
        if (dDiag.jsConsoleErrors.length) dReasons.push('console_js_error');
        if (dBlank) dReasons.push('blank_or_boot');
        if (!overflowOk) dReasons.push('horizontal_overflow');

        report.mobile.dashboard = {
          requestedPath: '/',
          finalUrl: dInfo.url,
          finalPath: dInfo.path,
          httpStatus: mNav.status,
          navigationError: mNav.error,
          h1: dInfo.h1,
          textLen: dInfo.textLen,
          mainTextLen: dInfo.mainTextLen,
          textSample: dInfo.textSample,
          blank: dBlank,
          viewportWidth: dInfo.viewportWidth,
          scrollWidth: dInfo.scrollWidth,
          overflowX: dInfo.overflowX,
          overflowOk,
          pageErrors: dDiag.pageErrors,
          consoleErrors: dDiag.consoleErrors,
          jsConsoleErrors: dDiag.jsConsoleErrors,
          networkConsoleErrors: dDiag.networkConsoleErrors,
          consoleWarnings: dDiag.consoleWarnings,
          reactWarnings: dDiag.reactWarnings,
          apiErrors: dDiag.apiErrors,
          requestFailures: dDiag.requestFailures,
          screenshot: dShot.absolutePath,
          screenshotRelative: dShot.file,
          screenshotExists: dShot.exists,
          navMenu: {
            opened: navOpened,
            navLinkCount: navLinksOpen,
            closed: navClosed,
            error: navError,
            pageErrors: nDiag.pageErrors,
            jsConsoleErrors: nDiag.jsConsoleErrors,
            apiErrors: nDiag.apiErrors,
            diagnostics: nDiag,
          },
          passed: dReasons.length === 0,
          failureReasons: dReasons,
        };
        log(`mobile / @390 overflow=${dInfo.overflowX}px navOpen=${navOpened} links=${navLinksOpen} ${dReasons.length === 0 ? 'ok' : 'FAIL(' + dReasons.join(',') + ')'}`);
        await mobileAuthCtx.close();
      } else {
        report.mobile.dashboard = { skipped: true, reason: 'no_storage_state' };
      }
    } else {
      report.routesSkipped = { reason: 'not_authenticated', total: ROUTES.length };
      report.mobile.dashboard = { skipped: true, reason: 'not_authenticated' };
      log('skipping authenticated routes/interactions/mobile-dashboard: login not completed');
    }
  } catch (e) {
    report.fatal = { stage: 'run', message: oneLine(String(e?.stack || e?.message || e), 800) };
    log(`FATAL: ${truncate(report.fatal.message, 240)}`);
  } finally {
    if (browser) {
      try { await Promise.race([browser.close(), sleep(10000)]); } catch { /* ignore */ }
    }
    if (tempStateDir) {
      try { fs.rmSync(tempStateDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }

  // -------------------------------------------------------------------------
  // Summary + findings (computed even when a fatal error occurred earlier)
  // -------------------------------------------------------------------------
  const routes = report.routes;
  const routePassed = routes.filter((r) => r.passed).length;
  const routeFailed = routes.filter((r) => !r.passed).length;
  const routesSkipped = report.auth.ok ? 0 : ROUTES.length;
  const publicEntries = Object.entries(report.publicPages);
  const publicPassed = publicEntries.filter(([, p]) => p && p.passed).length;
  const publicFailed = publicEntries.filter(([, p]) => p && !p.passed).length;
  const interEntries = Object.entries(report.interactions).filter(([, i]) => i && i.attempted);
  const interPassed = interEntries.filter(([, i]) => i.ok).length;
  const interFailed = interEntries.length - interPassed;
  const ruleEntries = Object.entries(report.rules).filter(([, r]) => r && typeof r.passed === 'boolean');
  const rulePassed = ruleEntries.filter(([, r]) => r.passed).length;
  const ruleFailed = ruleEntries.length - rulePassed;
  const mobileDash = report.mobile.dashboard;
  const mobileDashPassed = !!(mobileDash && !mobileDash.skipped && mobileDash.passed);
  const mobileLoginPassed = !!(report.mobile.login && report.mobile.login.passed);
  const mobileSetupPassed = !!(report.mobile.setup && report.mobile.setup.passed);

  const pending = collectPendingApi([desktopRec, mobileRec]);

  let totalPageErrors = 0;
  let totalJsConsoleErrors = 0;
  let totalReactWarnings = 0;
  for (const rec of [desktopRec, mobileRec]) {
    for (const b of Object.values(rec.buckets)) {
      totalPageErrors += b.pageErrors.length;
      totalJsConsoleErrors += b.jsConsoleErrors.length;
      totalReactWarnings += b.reactWarnings.length;
    }
  }

  report.summary = {
    passed: routePassed,
    failed: routeFailed + (routesSkipped > 0 ? 0 : 0),
    skipped: routesSkipped,
    total: ROUTES.length,
    routes: {
      total: ROUTES.length,
      passed: routePassed,
      failed: routeFailed,
      skipped: routesSkipped,
      failures: routes.filter((r) => !r.passed).map((r) => ({ path: r.path, reasons: r.failureReasons, detail: r.pageErrors[0] || r.navigationError || '' })),
    },
    publicPages: {
      total: publicEntries.length,
      passed: publicPassed,
      failed: publicFailed,
      failures: publicEntries.filter(([, p]) => p && !p.passed).map(([key, p]) => ({ key, reasons: p.failureReasons, detail: p.pageErrors[0] || '' })),
    },
    interactions: {
      total: interEntries.length,
      passed: interPassed,
      failed: interFailed,
      failures: interEntries.filter(([, i]) => !i.ok).map(([key, i]) => ({ key, name: i.name, failures: i.failures || [], detail: i.pageErrors?.[0] || i.openError || '' })),
    },
    rules: {
      total: ruleEntries.length,
      passed: rulePassed,
      failed: ruleFailed,
      failures: ruleEntries.filter(([, r]) => !r.passed).map(([name, r]) => ({
        name,
        detail: Array.isArray(r.violations)
          ? `${r.violations.length} 个违规元素: ` + r.violations.map((v) => `[${v.tag}${v.visible ? '' : ',hidden'}] "${v.text}"`).join('; ')
          : `count=${r.count ?? 'n/a'}`,
      })),
    },
    mobile: { loginOk: mobileLoginPassed, setupOk: mobileSetupPassed, dashboardOk: mobileDashPassed },
    authOk: !!report.auth.ok,
    pendingApi: pending.api,
    pendingApiCount: pending.api.length,
    backendErrorCount: pending.api.filter((e) => e.status >= 500 && e.status !== 501).length,
    networkRequestFailures: pending.networkFailures,
    reactWarningsCount: totalReactWarnings,
    pageErrorsCount: totalPageErrors,
    jsConsoleErrorsCount: totalJsConsoleErrors,
    overall: 'failed',
  };
  report.findings = buildFindings(report, [desktopRec, mobileRec], pending);

  const overallPassed = !report.fatal
    && report.auth.ok
    && routeFailed === 0 && routesSkipped === 0 && routes.length === ROUTES.length
    && publicFailed === 0 && publicEntries.length === 4
    && interFailed === 0 && interEntries.length === 4
    && ruleFailed === 0 && ruleEntries.length === 2
    && mobileDashPassed;
  report.summary.overall = overallPassed ? 'passed' : 'failed';
  report.durationMs = Date.now() - startedAt;

  // Screenshots: verify every entry exists on disk one final time.
  report.screenshots = screenshots.map((s) => ({
    ...s,
    exists: fs.existsSync(s.absolutePath),
    bytes: fs.existsSync(s.absolutePath) ? fs.statSync(s.absolutePath).size : 0,
  }));

  const exitCode = report.fatal ? 2 : overallPassed ? 0 : 1;
  report.exitCode = exitCode;

  try {
    fs.writeFileSync(cfg.reportPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  } catch (e) {
    log(`failed to write report: ${oneLine(String(e?.message || e), 200)}`);
  }
  log(`report written: ${cfg.reportPath}`);
  return { report, exitCode, reportPath: cfg.reportPath, shotDir: cfg.shotDir };
}
