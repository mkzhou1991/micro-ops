import { test, expect } from '@playwright/test';
import path from 'node:path';
import { runSmoke, REPO_ROOT } from '../lib/smoke.mjs';

// Thin Playwright Test wrapper around the same smoke suite used by e2e.mjs.
// Run with: npx playwright test   (inside tests/e2e)
// Artifacts: <repo>/.tmp/e2e-shots/pw (override with SHOT_DIR / E2E_REPORT).
test('MicroOps 控制台 E2E 冒烟：登录、17 路由、关键交互、响应式', async ({}, testInfo) => {
  test.setTimeout(900_000);
  const shotDir = path.resolve(REPO_ROOT, process.env.SHOT_DIR || '.tmp/e2e-shots/pw');
  const reportPath = path.resolve(REPO_ROOT, process.env.E2E_REPORT || path.join(shotDir, 'e2e-report.json'));
  const result = await runSmoke({ shots: shotDir, report: reportPath, log: (m) => console.log(`[e2e] ${m}`) });
  const { summary, auth } = result.report;
  testInfo.annotations.push({ type: 'report', description: reportPath });
  testInfo.annotations.push({ type: 'shots', description: shotDir });

  expect(auth.failure, `登录失败: ${JSON.stringify(auth.failure || {})}`).toBeFalsy();
  expect(auth.ok, '管理员登录（密码 + TOTP）应成功').toBe(true);
  expect(summary.routes.failed, `路由失败: ${JSON.stringify(summary.routes.failures)}`).toBe(0);
  expect(summary.publicPages.failed, `公开页失败: ${JSON.stringify(summary.publicPages.failures)}`).toBe(0);
  expect(summary.interactions.failed, `交互失败: ${JSON.stringify(summary.interactions.failures)}`).toBe(0);
  expect(summary.rules.failed, `规则失败: ${JSON.stringify(summary.rules.failures)}`).toBe(0);
  expect(summary.mobile.dashboardOk, '移动端总览（390x844）应无横向溢出/JS 异常').toBe(true);
});
