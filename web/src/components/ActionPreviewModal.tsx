import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import {
  errorMessage,
  executeAction,
  previewAction,
  type PreviewActionBody,
} from '../api/client';
import type { ActionPreview } from '../types';
import { riskLabel } from '../lib/format';
import { Btn, Modal, Pill, PrettyJson } from './ui';
import { useToast } from './Toast';

interface ConfirmationInfo {
  text: string;
  phrase: string;
  kind: string;
}

function parseConfirmation(rc: ActionPreview['required_confirmation']): ConfirmationInfo {
  if (!rc) return { text: '', phrase: '', kind: 'confirm' };
  if (typeof rc === 'string') return { text: rc, phrase: '', kind: 'confirm' };
  if (Array.isArray(rc)) return { text: rc.map(String).join('；'), phrase: '', kind: 'confirm' };
  if (typeof rc === 'object') {
    const kind = rc.kind ?? 'confirm';
    const phrase = rc.phrase ?? '';
    if (kind === 'phrase' && phrase) {
      return { text: `高风险操作：需要输入确认短语「${phrase}」后才能执行`, phrase, kind };
    }
    return { text: kind === 'confirm' ? '需要人工确认后才会提交任务' : `确认方式：${kind}`, phrase: '', kind };
  }
  return { text: '', phrase: '', kind: 'confirm' };
}

function DiffView({ diff }: { diff: unknown }) {
  if (diff === null || diff === undefined || diff === '') {
    return <div className="muted small">后端预览未提供 diff 内容。</div>;
  }
  if (typeof diff === 'string') {
    return <pre className="code-block diff-block" style={{ maxHeight: 240, overflow: 'auto', margin: 0 }}>{diff}</pre>;
  }
  if (Array.isArray(diff) && diff.every((d) => typeof d === 'string')) {
    return <pre className="code-block diff-block" style={{ maxHeight: 240, overflow: 'auto', margin: 0 }}>{(diff as string[]).join('\n')}</pre>;
  }
  return <PrettyJson value={diff} maxHeight={260} />;
}

interface ActionPreviewModalProps {
  open: boolean;
  onClose: () => void;
  onDone: (jobId: string) => void;
  actionType: string;
  targets: string[];
  params: Record<string, unknown>;
  title?: string;
  description?: ReactNode;
  targetLabels?: Record<string, string>;
  previewExtra?: Record<string, unknown>;
  initialReason?: string;
}

/**
 * Canonical controlled-action flow:
 *   collect reason -> POST /actions/preview -> show backend summary/diff/confirmation ->
 *   explicit ack (and phrase when required) -> POST /actions (Idempotency-Key) -> job_id.
 */
export default function ActionPreviewModal({
  open,
  onClose,
  onDone,
  actionType,
  targets,
  params,
  title = '受控动作预览',
  description,
  targetLabels,
  previewExtra,
  initialReason,
}: ActionPreviewModalProps) {
  const toast = useToast();
  const [phase, setPhase] = useState<'form' | 'preview'>('form');
  const [reason, setReason] = useState('');
  const [preview, setPreview] = useState<ActionPreview | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [ack, setAck] = useState(false);
  const [phraseInput, setPhraseInput] = useState('');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setPhase('form');
      setReason(initialReason ?? '');
      setPreview(null);
      setPreviewing(false);
      setExecuting(false);
      setAck(false);
      setPhraseInput('');
      setError(null);
    }
  }, [open, actionType, initialReason]);

  const confirmation = useMemo(() => parseConfirmation(preview?.required_confirmation), [preview]);
  const busy = previewing || executing;
  const previewPayloadKeys = useMemo(() => Object.keys(params ?? {}), [params]);

  const generatePreview = async () => {
    setError(null);
    if (!actionType.trim()) {
      setError('缺少动作类型（action_type），无法生成预览。');
      return;
    }
    if (!targets.length) {
      setError('请至少选择一个目标主机。');
      return;
    }
    if (!reason.trim()) {
      setError('请填写操作原因。');
      return;
    }
    setPreviewing(true);
    try {
      const body: PreviewActionBody = {
        action_type: actionType,
        targets,
        params: params ?? {},
        reason: reason.trim(),
        ...(previewExtra ?? {}),
      };
      const result = await previewAction(body);
      if (!result || !result.preview_id) {
        setError('后端未返回 preview_id，无法进入确认步骤。');
        return;
      }
      setPreview(result);
      setPhase('preview');
      setAck(false);
      setPhraseInput('');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setPreviewing(false);
    }
  };

  const confirmExecute = async () => {
    if (!preview) return;
    setError(null);
    if (!ack) {
      setError('请勾选确认后再提交。');
      return;
    }
    if (confirmation.phrase && phraseInput !== confirmation.phrase) {
      setError('确认短语不匹配，请输入后端预览要求的完整短语。');
      return;
    }
    if (!reason.trim()) {
      setError('请填写操作原因。');
      return;
    }
    setExecuting(true);
    try {
      const res = await executeAction({ preview_id: preview.preview_id, confirmed: true, reason: reason.trim() });
      const jobId = typeof res?.job_id === 'string' && res.job_id ? res.job_id : '';
      if (!jobId) {
        setError('动作已提交，但后端未返回 job_id，请到任务中心确认是否已创建任务。');
        return;
      }
      toast('ok', '受控动作已提交', `任务 ${jobId} 已创建，可在任务中心查看逐主机结果`);
      onDone(jobId);
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setExecuting(false);
    }
  };

  const footer = phase === 'form' ? (
    <>
      <span className="left-note">生成预览不会对主机产生任何变更</span>
      <Btn onClick={onClose} disabled={previewing}>取消</Btn>
      <Btn variant="primary" loading={previewing} onClick={() => { void generatePreview(); }}>生成执行预览</Btn>
    </>
  ) : (
    <>
      <span className="left-note">仅展示后端预览结果；确认后才会创建任务</span>
      <Btn onClick={() => { setPhase('form'); setError(null); }} disabled={executing}>返回修改</Btn>
      <Btn variant="primary" loading={executing} disabled={!ack || (!!confirmation.phrase && phraseInput !== confirmation.phrase)} onClick={() => { void confirmExecute(); }}>
        确认执行
      </Btn>
    </>
  );

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      subtitle={phase === 'form' ? '步骤 1 / 2 · 填写原因并生成后端预览' : '步骤 2 / 2 · 核对影响后确认'}
      width="wide"
      closeDisabled={busy}
      footer={footer}
    >
      {error ? (
        <div className="field-error mb12" role="alert" style={{ display: 'flex', gap: 6, alignItems: 'flex-start' }}>
          <AlertTriangle size={15} style={{ flex: 'none', marginTop: 2 }} />
          <span>{error}</span>
        </div>
      ) : null}

      {phase === 'form' ? (
        <>
          {description ? <div className="confirm-desc">{description}</div> : null}
          <div className="preview-grid">
            <div className="preview-box">
              <div className="preview-label">动作类型</div>
              <div className="mono" style={{ fontWeight: 600 }}>{actionType || '—'}</div>
            </div>
            <div className="preview-box">
              <div className="preview-label">目标数量</div>
              <div><b>{targets.length}</b> 台主机</div>
            </div>
          </div>
          <div className="field">
            <label>目标主机</label>
            <div className="preview-targets">
              {targets.map((id) => (
                <div className="preview-target" key={id}>
                  <span className="pt-name">{targetLabels?.[id] ?? id}</span>
                  {targetLabels?.[id] ? <span className="mono muted small">{id}</span> : null}
                </div>
              ))}
            </div>
          </div>
          <div className="field">
            <label>动作参数</label>
            {previewPayloadKeys.length > 0 ? <PrettyJson value={params} maxHeight={180} /> : <div className="muted small">该动作无需额外参数。</div>}
          </div>
          <div className="field">
            <label htmlFor="action-reason">操作原因（必填，将写入任务与审计）</label>
            <textarea
              id="action-reason"
              className="input"
              rows={3}
              maxLength={512}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="请说明本次操作的背景与依据，例如：处理告警 A-…／变更单 CHG-…"
              disabled={previewing}
            />
          </div>
          <div className="warn-banner blue" style={{ marginBottom: 0 }}>
            <ShieldAlert size={16} />
            <div>
              所有变更都通过「预览 → 确认 → 任务 → 审计」链路。服务端会校验当前账号权限、主机状态与能力开关；离线主机、未开启能力或不在授权范围内的主机不会进入执行队列，具体以预览返回为准。
            </div>
          </div>
        </>
      ) : preview ? (
        <>
          <div className="row" style={{ marginBottom: 12 }}>
            <Pill tone={preview.risk_level === 'L3' ? 'crit' : preview.risk_level === 'L2' ? 'warn' : 'info'}>{riskLabel(preview.risk_level)}</Pill>
            <span className="mono small muted">preview_id: {preview.preview_id}</span>
          </div>
          <div className="preview-summary">
            <div className="preview-label">影响摘要（来自后端）</div>
            <div>{preview.summary || '后端未提供文字摘要，请结合下方目标与差异信息核对。'}</div>
          </div>

          {preview.targets && preview.targets.length > 0 ? (
            <div className="field">
              <label>预览目标</label>
              <div className="preview-targets">
                {preview.targets.map((t, i) => {
                  const state = (t.state ?? '').toLowerCase();
                  const bad = state && !['ok', 'ready', 'online'].includes(state);
                  return (
                    <div key={`${t.host_id ?? i}`} className={`preview-target ${bad ? 'offline' : ''}`}>
                      <span className="pt-name">{t.host_name ?? targetLabels?.[t.host_id ?? ''] ?? t.host_id ?? `目标 ${i + 1}`}</span>
                      {t.current_status ? <span className="tag">当前状态 {t.current_status}</span> : null}
                      {t.state ? <Pill tone={bad ? 'crit' : 'ok'}>{t.state}</Pill> : null}
                      {t.message ? <span className="small muted">{t.message}</span> : null}
                    </div>
                  );
                })}
              </div>
            </div>
          ) : null}

          <div className="field">
            <label>影响差异（后端 diff，仅原样展示）</label>
            <DiffView diff={preview.diff} />
          </div>

          <div className="field">
            <label>预览参数</label>
            <PrettyJson value={{ action_type: preview.action_type ?? actionType, params: preview.params ?? params }} maxHeight={160} />
          </div>

          {confirmation.text ? (
            <div className={`risk-banner ${preview.risk_level === 'L3' ? 'l3' : 'l2'}`}>
              <AlertTriangle size={16} style={{ flex: 'none', marginTop: 2 }} />
              <div>
                <b>确认要求：</b>{confirmation.text}
                {preview.expires_at ? <div className="small">预览有效期至 {new Date(preview.expires_at).toLocaleString('zh-CN', { hour12: false })}</div> : null}
              </div>
            </div>
          ) : null}

          {confirmation.phrase ? (
            <div className="field">
              <label htmlFor="confirm-phrase">输入确认短语（区分大小写）</label>
              <input
                id="confirm-phrase"
                className="input mono"
                value={phraseInput}
                autoComplete="off"
                onChange={(e) => setPhraseInput(e.target.value)}
                placeholder={confirmation.phrase}
                disabled={executing}
              />
            </div>
          ) : null}

          <div className="field">
            <label htmlFor="execute-reason">操作原因</label>
            <textarea
              id="execute-reason"
              className="input"
              rows={2}
              maxLength={512}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              disabled={executing}
            />
          </div>

          <label className="check-line" style={{ cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={ack}
              onChange={(e) => setAck(e.target.checked)}
              disabled={executing}
              style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }}
            />
            <span>
              {confirmation.text ? `我已阅读上述预览内容，并确认：${confirmation.text.replace(/^需要/, '')}` : '我已阅读上述预览内容与影响摘要，确认按此执行'}
              。若对差异有疑问，请返回取消并联系管理员。
            </span>
          </label>
          <div className="form-note mt8">
            <CheckCircle2 size={12} style={{ verticalAlign: -2 }} /> 提交时会携带 Idempotency-Key 防止重复创建任务；确认后跳转任务中心查看结果。
          </div>
        </>
      ) : null}
    </Modal>
  );
}
