import { useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CheckCircle2,
  Clock3,
  DatabaseBackup,
  Eye,
  FileCheck2,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { api, errorMessage } from '../api/client';
import type { BackupDrill, BackupDrillStep, BackupItem } from '../types';
import {
  backupStatusMeta,
  fmtBytes,
  fmtDateTime,
  fmtDuration,
  fmtRelative,
} from '../lib/format';
import { itemsOf, toText } from '../lib/list';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  CopyButton,
  Drawer,
  EmptyState,
  ErrorState,
  Field,
  KpiCard,
  Modal,
  PageHeader,
  Pill,
  PrettyJson,
  ReadOnlyBanner,
  Skeleton,
} from '../components/ui';
import { useToast } from '../components/Toast';

function drillStatusMeta(status?: string): { tone: 'ok' | 'crit' | 'warn' | 'info' | 'neutral'; label: string } {
  switch ((status ?? '').toLowerCase()) {
    case 'succeeded':
    case 'success':
    case 'passed':
    case 'ok':
      return { tone: 'ok', label: '通过' };
    case 'failed':
    case 'failure':
    case 'error':
      return { tone: 'crit', label: '失败' };
    case 'running':
      return { tone: 'info', label: '进行中' };
    case 'pending':
    case 'queued':
      return { tone: 'warn', label: '等待中' };
    default:
      return { tone: 'neutral', label: status || '未知' };
  }
}

function stepState(step: BackupDrillStep): 'ok' | 'fail' | 'pending' {
  if (step.ok === true) return 'ok';
  if (step.ok === false) return 'fail';
  const s = (step.status ?? '').toLowerCase();
  if (['ok', 'passed', 'success', 'succeeded', 'done', 'completed'].includes(s)) return 'ok';
  if (['failed', 'failure', 'error', 'fail'].includes(s)) return 'fail';
  return 'pending';
}

function DrillBlock({ drill, defaultOpen = true }: { drill: BackupDrill; defaultOpen?: boolean }) {
  const meta = drillStatusMeta(drill.status);
  const steps = drill.steps ?? [];
  const duration = drill.started_at && drill.finished_at
    ? Math.max(0, Math.round((new Date(drill.finished_at).getTime() - new Date(drill.started_at).getTime()) / 1000))
    : null;
  return (
    <details className="panel-card" style={{ boxShadow: 'none', marginBottom: 10 }} open={defaultOpen}>
      <summary style={{ cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', listStyle: 'none' }}>
        <FileCheck2 size={15} />
        <b className="mono" style={{ fontSize: 12.5 }}>{drill.id}</b>
        <Pill tone={meta.tone} dot>{meta.label}</Pill>
        <span className="small muted">{fmtDateTime(drill.started_at)} → {drill.finished_at ? fmtDateTime(drill.finished_at) : '进行中/未知'}{duration !== null ? ` · 耗时 ${fmtDuration(duration)}` : ''}</span>
      </summary>
      <div className="mt12">
        {steps.length === 0 ? (
          <div className="empty-inline">后端未返回演练步骤明细；演练状态为「{meta.label}」。</div>
        ) : (
          <ul className="backup-check" style={{ paddingLeft: 0, margin: 0 }}>
            {steps.map((st, i) => {
              const state = stepState(st);
              return (
                <li key={i} className={state === 'pending' ? 'off' : ''}>
                  {state === 'ok' ? <CheckCircle2 size={15} style={{ color: '#059669' }} /> : state === 'fail' ? <XCircle size={15} style={{ color: '#dc2626' }} /> : <Clock3 size={15} style={{ color: '#94a3b8' }} />}
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <b style={{ fontSize: 12.5 }}>{st.name || st.title || `步骤 ${i + 1}`}</b>
                    {st.message || st.detail ? <div className="small muted" style={{ lineHeight: 1.65, overflowWrap: 'anywhere' }}>{st.message || st.detail}</div> : null}
                  </div>
                  <span className={`small ${state === 'ok' ? 'signal good' : state === 'fail' ? 'signal bad' : 'muted'}`}>
                    {state === 'ok' ? '通过' : state === 'fail' ? '失败' : '未完成'}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
        <div className="form-note mt8">恢复演练始终在隔离目录进行，不覆盖生产数据、不修改业务文件；以上步骤结果均由后端返回。</div>
      </div>
    </details>
  );
}

export default function BackupPage() {
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canManage = can('backup.manage');
  const canRead = can('backup.read');

  const backupsQuery = useQuery({
    queryKey: ['backups'],
    queryFn: ({ signal }) => api.get<BackupItem[] | { items: BackupItem[] }>('/backups', { signal }),
    enabled: canRead,
    retry: false,
    refetchInterval: 30_000,
  });
  const items = useMemo(() => {
    const list = itemsOf<BackupItem>(backupsQuery.data);
    return [...list].sort((a, b) => {
      const ta = a.started_at ? new Date(a.started_at).getTime() : 0;
      const tb = b.started_at ? new Date(b.started_at).getTime() : 0;
      return tb - ta;
    });
  }, [backupsQuery.data]);
  const latest = items[0];

  // run backup
  const [runOpen, setRunOpen] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [runAck, setRunAck] = useState(false);
  const [runBusy, setRunBusy] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runResult, setRunResult] = useState<string | null>(null);

  // drill
  const [drillTarget, setDrillTarget] = useState<BackupItem | null>(null);
  const [drillBusy, setDrillBusy] = useState(false);
  const [drillError, setDrillError] = useState<string | null>(null);
  const [drillsFor, setDrillsFor] = useState<BackupItem | null>(null);
  const [freshDrill, setFreshDrill] = useState<BackupDrill | null>(null);

  // detail
  const [detailItem, setDetailItem] = useState<BackupItem | null>(null);

  const drillsQuery = useQuery({
    queryKey: ['backups', 'drills', drillsFor?.id],
    queryFn: ({ signal }) => api.get<BackupDrill[] | { items: BackupDrill[] }>(`/backups/${encodeURIComponent(drillsFor?.id ?? '')}/drills`, { signal }),
    enabled: !!drillsFor,
    retry: false,
  });
  const drills = useMemo(() => {
    const list = itemsOf<BackupDrill>(drillsQuery.data);
    if (freshDrill && !list.some((d) => d.id === freshDrill.id)) return [freshDrill, ...list];
    return list;
  }, [drillsQuery.data, freshDrill]);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['backups'] });
    qc.invalidateQueries({ queryKey: ['jobs'] });
    qc.invalidateQueries({ queryKey: ['dashboard'] });
  };

  const openRun = () => {
    setPassphrase('');
    setRunAck(false);
    setRunError(null);
    setRunOpen(true);
  };

  const submitRun = async () => {
    setRunError(null);
    if (!runAck) { setRunError('请勾选确认后再开始备份。'); return; }
    setRunBusy(true);
    try {
      const body: Record<string, unknown> = {};
      if (passphrase.trim()) body.passphrase = passphrase;
      const res = await api.post<Record<string, unknown> | undefined>('/backups/run', body);
      setPassphrase('');
      setRunOpen(false);
      let msg = '备份请求已提交，结果以服务端返回为准。';
      if (res && typeof res === 'object') {
        const jobId = typeof res.job_id === 'string' ? res.job_id : '';
        const id = typeof res.id === 'string' ? res.id : '';
        const st = typeof res.status === 'string' ? res.status : '';
        if (jobId) msg = `后端已创建备份任务 ${jobId}${st ? `（${st}）` : ''}，可在任务中心查看结果。`;
        else if (id) msg = `后端已创建备份记录 ${id}${st ? `（${st}）` : ''}。`;
        else if (typeof res.message === 'string') msg = res.message;
      }
      setRunResult(msg);
      toast('ok', '备份请求已提交', msg);
      invalidate();
    } catch (err) {
      setRunError(errorMessage(err));
    } finally {
      setRunBusy(false);
    }
  };

  const submitDrill = async () => {
    if (!drillTarget) return;
    setDrillBusy(true);
    setDrillError(null);
    try {
      const res = await api.post<BackupDrill>(`/backups/${encodeURIComponent(drillTarget.id)}/drill`, {});
      if (res && typeof res === 'object' && res.id) {
        setFreshDrill(res);
      }
      toast('ok', '恢复演练已执行', res?.status ? `结果：${drillStatusMeta(res.status).label}` : '请查看演练步骤结果');
      const target = drillTarget;
      setDrillTarget(null);
      setFreshDrill(res && typeof res === 'object' ? res : null);
      setDrillsFor(target);
      invalidate();
      qc.invalidateQueries({ queryKey: ['backups', 'drills', target.id] });
    } catch (err) {
      setDrillError(errorMessage(err));
    } finally {
      setDrillBusy(false);
    }
  };

  const openDrills = (b: BackupItem) => {
    setFreshDrill(null);
    setDrillsFor(b);
  };

  if (!canRead) {
    return (
      <div>
        <PageHeader title="备份与恢复" description="查看平台备份记录，运行备份与隔离目录恢复演练。" />
        <ErrorState error={new Error('当前账号缺少 backup.read 权限，无法查看备份与恢复演练。')} title="没有访问权限" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="备份与恢复"
        description="集中查看平台数据备份的状态、加密与 SHA-256 校验信息；在隔离目录执行恢复演练验证可恢复性，不覆盖生产数据、不修改业务文件。"
        meta={(
          <>
            <span className="tag blue">数据保护</span>
            <span className="pid">GET /backups · POST /backups/run · POST /backups/&#123;id&#125;/drill</span>
          </>
        )}
        actions={(
          <>
            <Btn icon={<RefreshCw size={14} />} loading={backupsQuery.isFetching} onClick={() => { void backupsQuery.refetch(); }}>刷新</Btn>
            {canManage ? <Btn variant="primary" icon={<DatabaseBackup size={15} />} onClick={openRun}>立即备份</Btn> : null}
          </>
        )}
      />

      <div className="warn-banner blue">
        <ShieldCheck size={16} />
        <div>
          <b>恢复演练默认在隔离目录进行</b>，不会覆盖生产数据，也不会写入业务目录。备份文件使用服务端配置的加密口令/密钥；页面不会显示或缓存口令。
        </div>
      </div>

      {!canManage ? (
        <ReadOnlyBanner text={readOnly ? '当前账号为只读成员：可以查看备份记录与演练历史，发起备份与恢复演练入口已隐藏。' : '当前账号缺少 backup.manage 权限：可以查看备份记录与演练历史，写操作入口已隐藏。'} />
      ) : null}

      {runResult ? (
        <div className="warn-banner blue" role="status">
          <CheckCircle2 size={16} />
          <div style={{ flex: 1 }}>{runResult}</div>
          <button type="button" className="link-btn" onClick={() => setRunResult(null)}>收起</button>
        </div>
      ) : null}

      <div className="kpi-grid cols4">
        <KpiCard label="备份记录" value={backupsQuery.isLoading ? '…' : String(items.length)} tone="blue" icon={<DatabaseBackup size={18} />} note="当前账号可见的历史备份" />
        <KpiCard
          label="最近一次备份"
          value={latest ? backupStatusMeta(latest.status).label : '暂无'}
          tone={latest ? (backupStatusMeta(latest.status).tone === 'crit' ? 'red' : backupStatusMeta(latest.status).tone === 'ok' ? 'green' : backupStatusMeta(latest.status).tone === 'warn' ? 'amber' : 'blue') : 'slate'}
          icon={<ShieldCheck size={18} />}
          note={latest ? `${fmtRelative(latest.started_at)} · ${latest.encrypted ? '已加密' : '未标记加密'}` : '尚未执行过备份'}
        />
        <KpiCard label="最近备份大小" value={latest ? fmtBytes(latest.size_bytes) : '—'} tone="cyan" icon={<FileCheck2 size={18} />} note={latest ? `SHA-256 ${latest.sha256 ? `${latest.sha256.slice(0, 12)}…` : '未提供'}` : '—'} />
        <KpiCard label="最近创建人" value={latest?.created_by || '—'} tone="violet" icon={<Clock3 size={18} />} note={latest ? fmtDateTime(latest.started_at) : '—'} />
      </div>

      {backupsQuery.error ? (
        <ErrorState error={backupsQuery.error} onRetry={() => { void backupsQuery.refetch(); }} />
      ) : backupsQuery.isLoading ? (
        <div className="table-wrap"><Skeleton variant="table" lines={6} /></div>
      ) : items.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<DatabaseBackup size={22} />}
            title="还没有备份记录"
            description="平台备份用于保护控制面配置与关键数据。执行备份后，这里会显示状态、大小、加密与 SHA-256 校验信息，并支持隔离目录恢复演练。"
            action={canManage ? <Btn variant="primary" icon={<DatabaseBackup size={15} />} onClick={openRun}>立即备份</Btn> : undefined}
          />
        </div>
      ) : (
        <div className="table-wrap">
          <table className="table" style={{ minWidth: 1120 }}>
            <thead>
              <tr>
                <th>备份记录</th>
                <th>状态</th>
                <th>大小</th>
                <th>加密</th>
                <th>SHA-256 校验</th>
                <th>开始 / 结束</th>
                <th>创建人</th>
                <th style={{ textAlign: 'right' }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {items.map((b) => {
                const st = backupStatusMeta(b.status);
                return (
                  <tr key={b.id}>
                    <td>
                      <div className="cell-main mono">{b.id}</div>
                      {b.error ? <div className="cell-sub" style={{ color: '#b91c1c' }}>错误：{toText(b.error, 80)}</div> : null}
                    </td>
                    <td><Pill tone={st.tone} dot>{st.label}</Pill></td>
                    <td className="nowrap">{fmtBytes(b.size_bytes)}</td>
                    <td>{b.encrypted === true ? <span className="tag green">已加密</span> : b.encrypted === false ? <span className="tag amber">未加密</span> : <span className="tag">未标记</span>}</td>
                    <td><span className="mono small" title={b.sha256 || ''}>{b.sha256 ? `${b.sha256.slice(0, 16)}…` : '—'}</span></td>
                    <td className="small nowrap">
                      <div>{fmtDateTime(b.started_at)}</div>
                      <div className="cell-sub">结束 {fmtDateTime(b.finished_at)}</div>
                    </td>
                    <td>{b.created_by || '—'}</td>
                    <td style={{ textAlign: 'right' }}>
                      <div className="table-actions" style={{ justifyContent: 'flex-end' }}>
                        <Btn size="sm" icon={<Eye size={13} />} onClick={() => setDetailItem(b)}>详情</Btn>
                        <Btn size="sm" icon={<FileCheck2 size={13} />} onClick={() => openDrills(b)}>演练记录</Btn>
                        {canManage ? (
                          <Btn
                            size="sm"
                            variant="primary"
                            disabled={b.status === 'running' || b.status === 'queued'}
                            title={b.status === 'running' || b.status === 'queued' ? '备份仍在进行中，请稍后再演练' : '在隔离目录验证该备份可恢复性'}
                            onClick={() => { setDrillError(null); setDrillTarget(b); }}
                          >
                            恢复演练
                          </Btn>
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

      <div className="footnote">
        备份由服务端调度执行并记录状态、大小、加密标记与 SHA-256。恢复演练不会覆盖生产数据：后端在隔离目录中恢复并逐步校验，步骤通过/失败结果会显示在演练记录中；演练结果不会自动应用到生产环境。
      </div>

      {/* Run backup modal */}
      <Modal
        open={runOpen}
        onClose={() => { if (!runBusy) setRunOpen(false); }}
        title="立即执行平台备份"
        subtitle="备份在服务端执行，页面只提交请求并展示结果"
        closeDisabled={runBusy}
        footer={(
          <>
            <span className="left-note">本次操作会写入审计</span>
            <Btn onClick={() => setRunOpen(false)} disabled={runBusy}>取消</Btn>
            <Btn variant="primary" loading={runBusy} disabled={!runAck} onClick={() => { void submitRun(); }}>开始备份</Btn>
          </>
        )}
      >
        {runError ? <div className="warn-banner red" role="alert">{runError}</div> : null}
        <div className="warn-banner blue">
          <DatabaseBackup size={16} />
          <div>备份会读取控制面配置与关键数据并写入服务端备份存储。若未填写下方口令，将使用服务端配置的备份口令/密钥；口令只随本次请求发送，不会被页面保存。</div>
        </div>
        <Field label="备份口令（可选，留空使用服务端口令）" htmlFor="backup-passphrase" hint="填写后将随请求提交给后端；请勿在不信任的终端上输入敏感口令">
          <input id="backup-passphrase" className="input" type="password" value={passphrase} autoComplete="new-password" onChange={(e) => setPassphrase(e.target.value)} disabled={runBusy} placeholder="留空使用服务端默认口令" />
        </Field>
        <label className="check-line" style={{ cursor: 'pointer' }}>
          <input type="checkbox" checked={runAck} onChange={(e) => setRunAck(e.target.checked)} disabled={runBusy} style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }} />
          <span>我确认立即发起一次平台备份；备份期间可能占用一定 CPU、磁盘与数据库资源，备份文件将保存在服务端。</span>
        </label>
      </Modal>

      {/* Drill confirm */}
      <ConfirmModal
        open={!!drillTarget}
        onClose={() => { if (!drillBusy) setDrillTarget(null); }}
        onConfirm={() => { void submitDrill(); }}
        title={`恢复演练 · ${drillTarget?.id ?? ''}`}
        description="恢复演练会在后端隔离目录中读取该备份、校验完整性并逐步验证可恢复性。演练不会覆盖生产数据、不会修改业务目录、不会自动恢复上线；请确认该备份当前不处于写入/运行状态。"
        confirmLabel="开始恢复演练"
        busy={drillBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认在隔离目录执行恢复演练，并知悉该演练不会覆盖生产数据"
        error={drillError}
      >
        <div className="confirm-facts">
          <span>备份：<span className="mono">{drillTarget?.id}</span></span>
          <span>状态：{drillTarget ? backupStatusMeta(drillTarget.status).label : '—'}</span>
          <span>大小：{fmtBytes(drillTarget?.size_bytes)}</span>
          <span>加密：{drillTarget?.encrypted ? '已加密' : '未标记加密'}</span>
        </div>
        <div className="form-note mb8">演练可能需要数十秒至数分钟；结果以步骤通过/失败展示。</div>
      </ConfirmModal>

      {/* Drill records drawer */}
      <Drawer
        open={!!drillsFor}
        onClose={() => { setDrillsFor(null); setFreshDrill(null); }}
        title={`恢复演练记录 · ${drillsFor?.id ?? ''}`}
        subtitle="在隔离目录执行，不覆盖生产数据；步骤结果由后端返回"
        width={720}
        footer={<Btn variant="primary" onClick={() => { setDrillsFor(null); setFreshDrill(null); }}>关闭</Btn>}
      >
        <div className="row between wrap mb12">
          <div className="row">
            <Pill tone={backupStatusMeta(drillsFor?.status).tone} dot>备份状态 {backupsForLabel(drillsFor)}</Pill>
            <span className="small muted">SHA-256 <span className="mono">{drillsFor?.sha256 ? `${drillsFor.sha256.slice(0, 20)}…` : '—'}</span></span>
          </div>
          <Btn size="sm" icon={<RefreshCw size={13} />} loading={drillsQuery.isFetching} onClick={() => { void drillsQuery.refetch(); }}>刷新</Btn>
        </div>
        {drillsQuery.error && !freshDrill ? (
          <ErrorState error={drillsQuery.error} onRetry={() => { void drillsQuery.refetch(); }} />
        ) : drillsQuery.isLoading && !freshDrill ? (
          <Skeleton variant="table" lines={4} />
        ) : drills.length === 0 ? (
          <EmptyState
            icon={<FileCheck2 size={22} />}
            title="该备份还没有恢复演练记录"
            description={canManage ? '点击「开始恢复演练」后，后端会在隔离目录校验备份并返回逐步结果。' : '需要 backup.manage 权限的成员发起恢复演练后，这里会显示步骤结果。'}
          />
        ) : (
          drills.map((d, i) => <DrillBlock key={d.id ?? i} drill={d} defaultOpen={i === 0} />)
        )}
      </Drawer>

      {/* Backup detail modal */}
      <Modal
        open={!!detailItem}
        onClose={() => setDetailItem(null)}
        title={`备份详情 · ${detailItem?.id ?? ''}`}
        width="wide"
        footer={<Btn variant="primary" onClick={() => setDetailItem(null)}>关闭</Btn>}
      >
        {detailItem ? (
          <>
            {detailItem.error ? <div className="warn-banner red" role="alert"><XCircle size={15} /><div><b>备份错误：</b>{toText(detailItem.error, 500)}</div></div> : null}
            <div className="confirm-facts">
              <span>状态：<Pill tone={backupStatusMeta(detailItem.status).tone}>{backupStatusMeta(detailItem.status).label}</Pill></span>
              <span>大小：{fmtBytes(detailItem.size_bytes)}</span>
              <span>加密：{detailItem.encrypted === true ? '已加密' : detailItem.encrypted === false ? '未加密' : '未标记'}</span>
              <span>创建人：{detailItem.created_by || '—'}</span>
              <span>开始：{fmtDateTime(detailItem.started_at)}</span>
              <span>结束：{fmtDateTime(detailItem.finished_at)}</span>
            </div>
            <div className="field">
              <label>SHA-256 校验值</label>
              <div className="row top">
                <div className="secret-box" style={{ flex: 1 }}>{detailItem.sha256 || '后端未提供校验值'}</div>
                {detailItem.sha256 ? <CopyButton text={detailItem.sha256} label="复制" size="sm" /> : null}
              </div>
            </div>
            <div className="field">
              <label>manifest（由后端返回）</label>
              {detailItem.manifest === null || detailItem.manifest === undefined ? <div className="muted small">后端未提供 manifest。</div> : typeof detailItem.manifest === 'string' ? <pre className="code-block">{detailItem.manifest}</pre> : <PrettyJson value={detailItem.manifest} maxHeight={260} />}
            </div>
            <div className="form-note">加密标记与校验值均由后端返回；页面不会在本地重新计算或修改备份文件。</div>
          </>
        ) : null}
      </Modal>
    </div>
  );
}

function backupsForLabel(b: BackupItem | null): string {
  return b ? backupStatusMeta(b.status).label : '—';
}
