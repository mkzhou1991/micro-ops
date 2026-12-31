import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Award,
  CheckCircle2,
  Pencil,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Trash2,
  XCircle,
} from 'lucide-react';
import { api, errorMessage } from '../api/client';
import type { CertificateItem, ProbeItem } from '../types';
import {
  fmtDateTime,
  fmtMs,
  fmtRelative,
} from '../lib/format';
import { itemsOf, parseJsonOrUndefined } from '../lib/list';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  EmptyState,
  ErrorState,
  Field,
  KpiCard,
  Modal,
  PageHeader,
  Pill,
  ReadOnlyBanner,
  Skeleton,
  Tabs,
} from '../components/ui';
import { useToast } from '../components/Toast';

type ProbeTab = 'probes' | 'certs';

const PROBE_TYPES = [
  { value: 'http', label: 'HTTP / HTTPS 探针' },
  { value: 'tcp', label: 'TCP 端口探针' },
  { value: 'tls', label: 'TLS 证书探针' },
];

interface ProbeFormState {
  id?: string;
  name: string;
  type: string;
  target: string;
  interval: string;
  timeout: string;
  configJson: string;
  enabled: boolean;
}

const EMPTY_PROBE: ProbeFormState = {
  name: '',
  type: 'http',
  target: '',
  interval: '60',
  timeout: '5',
  configJson: '{}',
  enabled: true,
};

function testResultView(raw: unknown): { ok: boolean | null; message: string; latency: number | null } {
  if (!raw || typeof raw !== 'object') {
    return { ok: null, message: typeof raw === 'string' ? raw : '测试已完成', latency: null };
  }
  const o = raw as Record<string, unknown>;
  const okVal = o.ok ?? o.success ?? o.last_success;
  const ok = typeof okVal === 'boolean' ? okVal : null;
  const message = String(o.message ?? o.error ?? o.last_message ?? (ok === true ? '探测成功' : ok === false ? '探测失败' : '测试已完成'));
  const lat = o.latency_ms ?? o.last_latency_ms;
  const latency = typeof lat === 'number' ? lat : null;
  return { ok, message, latency };
}

function certTone(days: number): { label: string; tone: 'ok' | 'warn' | 'crit' } {
  if (days < 0) return { label: `已过期 ${Math.abs(days)} 天`, tone: 'crit' };
  if (days <= 30) return { label: `剩余 ${days} 天`, tone: 'warn' };
  return { label: `剩余 ${days} 天`, tone: 'ok' };
}

export default function ProbesPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canManage = can('probes.manage');
  const canRead = can('probes.read');
  const tabParam = searchParams.get('tab');
  const tab: ProbeTab = tabParam === 'certs' ? 'certs' : 'probes';
  const setTab = (key: string) => {
    const next = new URLSearchParams(searchParams);
    if (key === 'probes') next.delete('tab');
    else next.set('tab', key);
    setSearchParams(next, { replace: true });
  };

  const probesQuery = useQuery({
    queryKey: ['probes'],
    queryFn: ({ signal }) => api.get<ProbeItem[] | { items: ProbeItem[] }>('/probes', { signal }),
    enabled: canRead,
    retry: false,
  });
  const probes = itemsOf<ProbeItem>(probesQuery.data);

  const certsQuery = useQuery({
    queryKey: ['certificates'],
    queryFn: ({ signal }) => api.get<CertificateItem[] | { items: CertificateItem[] }>('/certificates', { signal }),
    enabled: canRead || tab === 'certs',
    retry: false,
  });
  const certs = itemsOf<CertificateItem>(certsQuery.data);
  const sortedCerts = [...certs].sort((a, b) => (a.days_left ?? 0) - (b.days_left ?? 0));
  const expiredCount = certs.filter((c) => (c.days_left ?? 0) < 0).length;
  const soonCount = certs.filter((c) => (c.days_left ?? 0) >= 0 && (c.days_left ?? 0) <= 30).length;
  const normalCount = certs.filter((c) => (c.days_left ?? 0) > 30).length;

  // probe modal state
  const [modal, setModal] = useState<{ mode: 'create' | 'edit'; form: ProbeFormState } | null>(null);
  const [busy, setBusy] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);

  // test confirm
  const [testTarget, setTestTarget] = useState<ProbeItem | null>(null);
  const [testBusy, setTestBusy] = useState(false);
  const [testError, setTestError] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, { ok: boolean | null; message: string; latency: number | null }>>({});

  // delete confirm
  const [deleteTarget, setDeleteTarget] = useState<ProbeItem | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const openCreate = () => {
    setModalError(null);
    setModal({ mode: 'create', form: { ...EMPTY_PROBE } });
  };

  const openEdit = (p: ProbeItem) => {
    setModalError(null);
    setModal({
      mode: 'edit',
      form: {
        id: p.id,
        name: p.name ?? '',
        type: p.type ?? 'http',
        target: p.target ?? '',
        interval: String(p.interval_seconds ?? 60),
        timeout: String(p.timeout_seconds ?? 5),
        configJson: JSON.stringify(p.config ?? {}, null, 2),
        enabled: p.enabled !== false,
      },
    });
  };

  const submitProbe = async () => {
    if (!modal) return;
    const f = modal.form;
    setModalError(null);
    if (!f.name.trim()) { setModalError('请填写探针名称。'); return; }
    if (!f.type.trim()) { setModalError('请选择探针类型。'); return; }
    if (!f.target.trim()) { setModalError('请填写探测目标。'); return; }
    const interval = Number(f.interval);
    const timeout = Number(f.timeout);
    if (!Number.isInteger(interval) || interval < 5 || interval > 86400) { setModalError('探测间隔需为 5–86400 秒的整数。'); return; }
    if (!Number.isInteger(timeout) || timeout < 1 || timeout > interval) { setModalError('超时时间需为 1 到探测间隔之间的整数秒。'); return; }
    const cfg = parseJsonOrUndefined(f.configJson);
    if (!cfg.ok) { setModalError(`config 不是合法 JSON：${cfg.error}`); return; }
    if (cfg.value !== undefined && (typeof cfg.value !== 'object' || cfg.value === null || Array.isArray(cfg.value))) {
      setModalError('config 必须是一个 JSON 对象（或留空）。');
      return;
    }
    setBusy(true);
    try {
      const common = {
        name: f.name.trim(),
        type: f.type.trim(),
        target: f.target.trim(),
        interval_seconds: interval,
        timeout_seconds: timeout,
        config: cfg.value ?? {},
      };
      if (modal.mode === 'create') {
        await api.post('/probes', common);
        toast('ok', '探针已创建', f.name.trim());
      } else {
        await api.patch(`/probes/${encodeURIComponent(f.id ?? '')}`, { ...common, enabled: f.enabled });
        toast('ok', '探针已更新', f.name.trim());
      }
      setModal(null);
      await qc.invalidateQueries({ queryKey: ['probes'] });
      await qc.invalidateQueries({ queryKey: ['certificates'] });
    } catch (err) {
      setModalError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const submitTest = async () => {
    if (!testTarget) return;
    setTestBusy(true);
    setTestError(null);
    try {
      const res = await api.post<unknown>(`/probes/${encodeURIComponent(testTarget.id)}/test`, {});
      const view = testResultView(res);
      setTestResults((prev) => ({ ...prev, [testTarget.id]: view }));
      if (view.ok === false) toast('warn', '探测失败', view.message);
      else toast('ok', '探测完成', view.message);
      setTestTarget(null);
      await qc.invalidateQueries({ queryKey: ['probes'] });
      if (testTarget.type === 'tls') await qc.invalidateQueries({ queryKey: ['certificates'] });
    } catch (err) {
      setTestError(errorMessage(err));
    } finally {
      setTestBusy(false);
    }
  };

  const submitDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await api.del(`/probes/${encodeURIComponent(deleteTarget.id)}`);
      toast('ok', '探针已删除', deleteTarget.name);
      setDeleteTarget(null);
      await qc.invalidateQueries({ queryKey: ['probes'] });
      await qc.invalidateQueries({ queryKey: ['certificates'] });
    } catch (err) {
      setDeleteError(errorMessage(err));
    } finally {
      setDeleteBusy(false);
    }
  };

  if (!canRead) {
    return (
      <div>
        <PageHeader title="探针与证书" description="管理 HTTP / TCP / TLS 拨测探针，追踪 TLS 证书到期时间。" />
        <ErrorState error={new Error('当前账号缺少 probes.read 权限，无法查看探针与证书。')} title="没有访问权限" />
      </div>
    );
  }

  const enabledCount = probes.filter((p) => p.enabled !== false).length;
  const failingCount = probes.filter((p) => p.last_success === false).length;

  return (
    <div>
      <PageHeader
        title="探针与证书"
        description="通过 HTTP / TCP / TLS 拨测探针持续验证服务可用性，并集中追踪证书到期时间。探测请求由服务端发起并执行 SSRF 校验。"
        meta={(
          <>
            <span className="tag blue">资产</span>
            <span className="pid">GET /probes · GET /certificates</span>
          </>
        )}
        actions={(
          <>
            <Btn icon={<RefreshCw size={14} />} onClick={() => {
              if (tab === 'probes') { void probesQuery.refetch(); } else { void certsQuery.refetch(); }
            }}>刷新</Btn>
            {canManage && tab === 'probes' ? <Btn variant="primary" icon={<Plus size={15} />} onClick={openCreate}>新建探针</Btn> : null}
          </>
        )}
      />

      {!canManage ? (
        <ReadOnlyBanner text={readOnly ? '当前账号为只读成员：可以查看探针与证书状态，新建、编辑、删除与测试入口已隐藏。' : '当前账号缺少 probes.manage 权限：可以查看探针与证书状态，管理入口已隐藏。'} />
      ) : null}

      <Tabs items={[{ key: 'probes', label: '探针', count: probes.length }, { key: 'certs', label: '证书', count: certs.length }]} value={tab} onChange={setTab} />

      {tab === 'probes' ? (
        <>
          <div className="kpi-grid cols3">
            <KpiCard label="探针总数" value={probesQuery.isLoading ? '…' : String(probes.length)} tone="blue" icon={<Radar size={18} />} note="HTTP / TCP / TLS 拨测" />
            <KpiCard label="已启用" value={probesQuery.isLoading ? '…' : String(enabledCount)} tone="green" icon={<CheckCircle2 size={18} />} note={`停用 ${probes.length - enabledCount} 个`} />
            <KpiCard label="最近一次失败" value={probesQuery.isLoading ? '…' : String(failingCount)} tone={failingCount > 0 ? 'red' : 'green'} icon={<XCircle size={18} />} note="按各探针最近一次结果统计" />
          </div>

          {probesQuery.error ? (
            <ErrorState error={probesQuery.error} onRetry={() => { void probesQuery.refetch(); }} />
          ) : probesQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={6} /></div>
          ) : probes.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={<Radar size={22} />}
                title="还没有拨测探针"
                description="创建 HTTP、TCP 或 TLS 探针，定期验证业务端点可用性与证书有效期。目标地址会由后端 SSRF 策略校验。"
                action={canManage ? <Btn variant="primary" icon={<Plus size={15} />} onClick={openCreate}>新建探针</Btn> : undefined}
              />
            </div>
          ) : (
            <div className="table-wrap">
              <table className="table" style={{ minWidth: 1080 }}>
                <thead>
                  <tr>
                    <th>探针</th>
                    <th>类型</th>
                    <th>目标</th>
                    <th>间隔 / 超时</th>
                    <th>最近结果</th>
                    <th>延迟</th>
                    <th>状态</th>
                    <th style={{ textAlign: 'right' }}>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {probes.map((p) => {
                    const localResult = testResults[p.id];
                    const ok = localResult ? localResult.ok : p.last_success;
                    const message = localResult ? localResult.message : p.last_message;
                    const latency = localResult?.latency ?? p.last_latency_ms;
                    return (
                      <tr key={p.id}>
                        <td><div className="cell-main">{p.name}</div><div className="cell-sub mono">{p.id}</div></td>
                        <td><span className="tag blue">{p.type}</span></td>
                        <td><span className="mono small breakable">{p.target}</span>{p.config && Object.keys(p.config).length > 0 ? <div className="cell-sub mono">{JSON.stringify(p.config)}</div> : null}</td>
                        <td className="nowrap small">{p.interval_seconds ?? '—'} 秒 / {p.timeout_seconds ?? '—'} 秒</td>
                        <td>
                          <div>{ok === true ? <Pill tone="ok" dot>成功</Pill> : ok === false ? <Pill tone="crit" dot>失败</Pill> : <Pill tone="neutral" dot>暂无结果</Pill>}</div>
                          <div className="cell-sub breakable" title={message || ''}>{message || '—'}</div>
                          <div className="cell-sub">最近成功：{p.last_success === true ? fmtRelative((p as unknown as Record<string, string>).last_success_at ?? null) : '—'}</div>
                        </td>
                        <td className="nowrap">{fmtMs(latency)}</td>
                        <td>{p.enabled !== false ? <Pill tone="ok" dot>已启用</Pill> : <Pill tone="neutral" dot>已停用</Pill>}</td>
                        <td style={{ textAlign: 'right' }}>
                          <div className="table-actions" style={{ justifyContent: 'flex-end' }}>
                            <Btn size="sm" icon={<Play size={13} />} onClick={() => { setTestError(null); setTestTarget(p); }}>测试</Btn>
                            {canManage ? (
                              <>
                                <Btn size="sm" icon={<Pencil size={13} />} onClick={() => openEdit(p)}>编辑</Btn>
                                <Btn size="sm" danger icon={<Trash2 size={13} />} onClick={() => { setDeleteError(null); setDeleteTarget(p); }}>删除</Btn>
                              </>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="footnote">测试按钮会立即触发一次探测并返回结果（有确认提示）。探测目标必须通过后端 SSRF 策略校验；界面不提供绕过校验的参数。</div>
        </>
      ) : (
        <>
          <div className="kpi-grid cols4">
            <KpiCard label="证书总数" value={certsQuery.isLoading ? '…' : String(certs.length)} tone="blue" icon={<Award size={18} />} note="来自 TLS 探针发现" />
            <KpiCard label="30 天内到期" value={certsQuery.isLoading ? '…' : String(soonCount)} tone={soonCount > 0 ? 'amber' : 'green'} icon={<Award size={18} />} note="需要尽快安排续期" />
            <KpiCard label="已过期" value={certsQuery.isLoading ? '…' : String(expiredCount)} tone={expiredCount > 0 ? 'red' : 'green'} icon={<XCircle size={18} />} note="剩余天数小于 0" />
            <KpiCard label="正常" value={certsQuery.isLoading ? '…' : String(normalCount)} tone="green" icon={<CheckCircle2 size={18} />} note="剩余天数大于 30 天" />
          </div>

          {certsQuery.error ? (
            <ErrorState error={certsQuery.error} onRetry={() => { void certsQuery.refetch(); }} />
          ) : certsQuery.isLoading ? (
            <div className="table-wrap"><Skeleton variant="table" lines={6} /></div>
          ) : sortedCerts.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={<Award size={22} />}
                title="还没有发现证书"
                description="创建 TLS 类型探针并成功完成一次探测后，服务端会记录目标证书的颁发者、到期时间与剩余天数。"
                action={canManage ? <Btn variant="primary" icon={<Plus size={15} />} onClick={() => { setTab('probes'); openCreate(); }}>新建 TLS 探针</Btn> : undefined}
              />
            </div>
          ) : (
            <div className="table-wrap">
              <table className="table" style={{ minWidth: 900 }}>
                <thead>
                  <tr>
                    <th>域名 / 端口</th>
                    <th>颁发者</th>
                    <th>到期时间</th>
                    <th>剩余天数</th>
                    <th>状态</th>
                    <th>发现探针</th>
                  </tr>
                </thead>
                <tbody>
                  {sortedCerts.map((c) => {
                    const tone = certTone(c.days_left ?? 0);
                    return (
                      <tr key={c.id}>
                        <td>
                          <div className="cell-main mono">{c.domain}{c.port ? `:${c.port}` : ''}</div>
                          <div className="cell-sub mono">{c.id}</div>
                        </td>
                        <td><span className="breakable">{c.issuer || '—'}</span></td>
                        <td className="nowrap">{fmtDateTime(c.not_after)}</td>
                        <td><Pill tone={tone.tone} dot>{tone.label}</Pill></td>
                        <td>
                          <Pill tone={tone.tone}>{c.status || (tone.tone === 'crit' ? 'expired' : tone.tone === 'warn' ? 'expiring' : 'ok')}</Pill>
                        </td>
                        <td>{c.probe_name || '—'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="footnote">证书按剩余天数升序排列（最紧急的在前）。统计口径：已过期 = 剩余天数 &lt; 0；30 天内到期 = 0–30 天；正常 = 大于 30 天。证书续期不在当前版本范围内，请到证书签发侧处理。</div>
        </>
      )}

      {/* Probe form modal */}
      <Modal
        open={!!modal}
        onClose={() => { if (!busy) setModal(null); }}
        title={modal?.mode === 'create' ? '新建拨测探针' : `编辑探针 · ${modal?.form.name ?? ''}`}
        subtitle="探测由服务端发起；目标地址与配置均由后端校验"
        width="wide"
        closeDisabled={busy}
        footer={(
          <>
            <span className="left-note">探针变更会写入审计</span>
            <Btn onClick={() => setModal(null)} disabled={busy}>取消</Btn>
            <Btn variant="primary" loading={busy} onClick={() => { void submitProbe(); }}>{modal?.mode === 'create' ? '创建探针' : '保存修改'}</Btn>
          </>
        )}
      >
        {modalError ? <div className="warn-banner red" role="alert">{modalError}</div> : null}
        {modal ? (
          <>
            <div className="form-grid">
              <Field label="探针名称" required htmlFor="probe-name">
                <input id="probe-name" className="input" value={modal.form.name} onChange={(e) => setModal({ ...modal, form: { ...modal.form, name: e.target.value } })} placeholder="例如 官网 HTTPS / 核心 API" disabled={busy} maxLength={128} />
              </Field>
              <Field label="探针类型" required htmlFor="probe-type">
                <select id="probe-type" className="input" value={modal.form.type} onChange={(e) => setModal({ ...modal, form: { ...modal.form, type: e.target.value } })} disabled={busy}>
                  {PROBE_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
                  {!PROBE_TYPES.some((t) => t.value === modal.form.type) ? <option value={modal.form.type}>{modal.form.type}</option> : null}
                </select>
              </Field>
              <div className="full">
                <Field
                  label="探测目标" required htmlFor="probe-target"
                  hint={modal.form.type === 'http' ? '例如 https://api.example.com/healthz' : modal.form.type === 'tls' ? '例如 api.example.com:443' : '例如 db.example.com:5432'}
                >
                  <input id="probe-target" className="input mono" value={modal.form.target} onChange={(e) => setModal({ ...modal, form: { ...modal.form, target: e.target.value } })} placeholder={modal.form.type === 'tls' ? 'host:port' : modal.form.type === 'tcp' ? 'host:port' : 'https://host/path'} disabled={busy} spellCheck={false} />
                </Field>
              </div>
              <Field label="探测间隔（秒）" required htmlFor="probe-interval" hint="5 – 86400 秒">
                <input id="probe-interval" className="input" type="number" min={5} max={86400} value={modal.form.interval} onChange={(e) => setModal({ ...modal, form: { ...modal.form, interval: e.target.value } })} disabled={busy} />
              </Field>
              <Field label="超时时间（秒）" required htmlFor="probe-timeout" hint="1 秒至探测间隔之间">
                <input id="probe-timeout" className="input" type="number" min={1} value={modal.form.timeout} onChange={(e) => setModal({ ...modal, form: { ...modal.form, timeout: e.target.value } })} disabled={busy} />
              </Field>
              <div className="full">
                <Field
                  label="扩展配置 config（JSON 对象，可选）" htmlFor="probe-config"
                  hint={modal.form.type === 'tls' ? 'TLS 探针可在 config 中配置证书校验相关参数（如期望的 SNI）；字段由后端定义。' : 'HTTP 探针可配置期望状态码、Host 头、校验关键字等；字段由后端定义。'}
                >
                  <textarea id="probe-config" className="input mono" rows={4} value={modal.form.configJson} onChange={(e) => setModal({ ...modal, form: { ...modal.form, configJson: e.target.value } })} disabled={busy} spellCheck={false} />
                </Field>
              </div>
              <div className="full">
                <label className="check-line" style={{ cursor: 'pointer' }}>
                  <input type="checkbox" checked={modal.form.enabled} onChange={(e) => setModal({ ...modal, form: { ...modal.form, enabled: e.target.checked } })} disabled={busy} />
                  <span>启用该探针（仅编辑时提交；新建探针默认启用）</span>
                </label>
              </div>
            </div>
            <div className="form-note mt8">目标地址、协议与 config 均由后端做 SSRF 与参数校验；本页面不会直接访问目标。配置中的敏感字段（如认证头）会由服务端脱敏。</div>
          </>
        ) : null}
      </Modal>

      <ConfirmModal
        open={!!testTarget}
        onClose={() => { if (!testBusy) setTestTarget(null); }}
        onConfirm={() => { void submitTest(); }}
        title={`立即测试探针 · ${testTarget?.name ?? ''}`}
        description="将立即由服务端向探测目标发起一次请求并返回结果，用于验证配置是否正确。目标地址受后端 SSRF 策略约束；不会对任何主机执行变更。"
        confirmLabel="立即测试"
        busy={testBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认立即对该目标发起一次探测"
        error={testError}
      >
        <div className="confirm-facts">
          <span>类型：{testTarget?.type}</span>
          <span>目标：<span className="mono breakable">{testTarget?.target}</span></span>
        </div>
      </ConfirmModal>

      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => { if (!deleteBusy) setDeleteTarget(null); }}
        onConfirm={() => { void submitDelete(); }}
        title={`删除探针 · ${deleteTarget?.name ?? ''}`}
        description="删除后不再执行该探针的拨测计划，其历史结果与发现的证书记录可能保留。此操作不可撤销。"
        confirmLabel="删除探针"
        danger
        busy={deleteBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认删除该探针"
        error={deleteError}
      >
        <div className="confirm-facts">
          <span>类型：{deleteTarget?.type}</span>
          <span>目标：<span className="mono breakable">{deleteTarget?.target}</span></span>
        </div>
      </ConfirmModal>
    </div>
  );
}
