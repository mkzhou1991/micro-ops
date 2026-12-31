import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  Bot,
  BookOpen,
  CheckCircle2,
  MessageSquare,
  Pencil,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  Sparkles,
  Square,
  Trash2,
} from 'lucide-react';
import {
  api,
  ApiError,
  buildQuery,
  errCode,
  errorMessage,
  isAbortError,
  postSse,
} from '../api/client';
import type {
  AiConversation,
  AiConversationDetail,
  AiMessage,
  AiProvider,
  AiSettings,
  Citation,
  EvalItem,
  KnowledgeDoc,
} from '../types';
import {
  fmtDateTime,
  fmtRelative,
} from '../lib/format';
import { itemsOf, toText } from '../lib/list';
import { useAuth } from '../hooks/useAuth';
import {
  Btn,
  ConfirmModal,
  EmptyState,
  ErrorState,
  Field,
  KeyValue,
  Modal,
  PageHeader,
  Pill,
  PrettyJson,
  ReadOnlyBanner,
  Skeleton,
  Tabs,
} from '../components/ui';
import { useToast } from '../components/Toast';

type AiTab = 'chat' | 'knowledge' | 'models' | 'conversations';
const TAB_KEYS: AiTab[] = ['chat', 'knowledge', 'models', 'conversations'];

const SUGGESTIONS = [
  '总结当前活跃告警，并给出优先排查顺序',
  '哪些主机的磁盘使用率较高？列出对应告警',
  '解释最近的受控任务为什么失败，引用相关主机与任务',
  '根据知识库说明如何安全地重启一个 systemd 服务',
];

function normalizeConversations(data: unknown): AiConversation[] {
  if (!data) return [];
  if (Array.isArray(data)) return data as AiConversation[];
  if (typeof data === 'object') {
    const o = data as Record<string, unknown>;
    if (Array.isArray(o.items)) return o.items as AiConversation[];
    if (Array.isArray(o.conversations)) return o.conversations as AiConversation[];
  }
  return [];
}

function evalItems(data: unknown): EvalItem[] {
  if (!data) return [];
  if (Array.isArray(data)) return data as EvalItem[];
  if (typeof data === 'object') {
    const o = data as Record<string, unknown>;
    if (Array.isArray(o.items)) return o.items as EvalItem[];
    if (Array.isArray(o.evals)) return o.evals as EvalItem[];
    if (Array.isArray(o.runs)) return o.runs as EvalItem[];
  }
  return [];
}

function citationTarget(c: Citation | string): { label: string; to?: string; href?: string; knowledge?: boolean } {
  if (typeof c === 'string') {
    if (c.startsWith('/')) return { label: c, to: c };
    if (/^https?:\/\//i.test(c)) return { label: c, href: c };
    return { label: c };
  }
  const str = (v: unknown): string => (typeof v === 'string' ? v : '');
  const id = str(c.ref_id) || str(c.id);
  const label = str(c.title) || str(c.label) || str(c.name) || id || '来源';
  const type = (str(c.ref_type) || str(c.type)).toLowerCase();
  const url = str(c.url);
  if (url) {
    if (url.startsWith('/')) return { label, to: url };
    if (/^https?:\/\//i.test(url)) return { label, href: url };
  }
  if (id) {
    if (type.includes('host')) return { label, to: `/hosts/${encodeURIComponent(id)}` };
    if (type.includes('alert')) return { label, to: `/alerts/${encodeURIComponent(id)}` };
    if (type.includes('threat')) return { label, to: `/threats?highlight=${encodeURIComponent(id)}` };
    if (type.includes('job') || type.includes('action')) return { label, to: `/jobs?job=${encodeURIComponent(id)}` };
    if (type.includes('knowledge') || type.includes('kb') || type.includes('doc')) return { label, knowledge: true };
    if (type.includes('timeline')) return { label, to: '/timeline' };
  }
  if (type.includes('knowledge') || type.includes('kb')) return { label, knowledge: true };
  return { label };
}

function CitationChip({ citation, onKnowledge }: { citation: Citation | string; onKnowledge: () => void }) {
  const target = citationTarget(citation);
  if (target.to) {
    return <Link to={target.to} className="cite"><BookOpen size={11} /> {target.label}</Link>;
  }
  if (target.href) {
    return <a href={target.href} target="_blank" rel="noopener noreferrer" className="cite"><BookOpen size={11} /> {target.label}</a>;
  }
  if (target.knowledge) {
    return <button type="button" className="cite" onClick={onKnowledge} style={{ cursor: 'pointer' }}><BookOpen size={11} /> {target.label}</button>;
  }
  return <span className="cite" title="引用来源（无可跳转地址）"><BookOpen size={11} /> {target.label}</span>;
}

/** Safe plain-text rendering of assistant/user content. Never uses dangerouslySetInnerHTML. */
function PlainContent({ text }: { text: string }) {
  if (!text) return null;
  return <div className="ai-text">{text}</div>;
}

function MessageBubble({ msg, onKnowledge }: { msg: AiMessage; onKnowledge: () => void }) {
  const isUser = msg.role === 'user';
  const citations = Array.isArray(msg.citations) ? msg.citations : [];
  const hasToolCalls = msg.tool_calls !== undefined && msg.tool_calls !== null && !(Array.isArray(msg.tool_calls) && msg.tool_calls.length === 0);
  return (
    <div className={`msg ${isUser ? 'user' : 'ai'}`}>
      <div className="msg-avatar" aria-hidden="true">{isUser ? '我' : <Sparkles size={14} />}</div>
      <div className={`msg-bubble ${msg.error_code ? 'bad' : ''}`}>
        {hasToolCalls ? (
          <details className="tool-call">
            <summary><Bot size={13} /> 工具调用记录 <span className="tc-status">只读</span></summary>
            <div className="tc-body"><PrettyJson value={msg.tool_calls} maxHeight={180} /></div>
          </details>
        ) : null}
        <PlainContent text={msg.content || (msg.error_code ? '（该消息未能生成内容）' : '')} />
        {msg.error_code ? <div className="field-error mt4">错误码：<span className="mono">{msg.error_code}</span></div> : null}
        {citations.length > 0 ? (
          <div className="citation-list">
            {citations.map((c, i) => <CitationChip key={i} citation={c} onKnowledge={onKnowledge} />)}
          </div>
        ) : null}
        {!isUser ? (
          <div className="ai-disclaimer"><Sparkles size={12} /> 只读，不执行动作；结论需查看引用来源{citations.length === 0 ? '（本条未附带引用，请谨慎参考）' : ''}</div>
        ) : null}
        {msg.created_at ? <div className="small muted mt4">{fmtDateTime(msg.created_at)}</div> : null}
      </div>
    </div>
  );
}

interface StreamTool {
  key: string;
  name: string;
  args: string;
  result: string | null;
  durationMs: number | null;
}

export default function AiPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const qc = useQueryClient();
  const toast = useToast();
  const { can, readOnly } = useAuth();
  const canManage = can('ai.manage');
  const canUse = can('ai.use') || canManage;

  const tabParam = searchParams.get('tab');
  const tab: AiTab = tabParam && (TAB_KEYS as string[]).includes(tabParam) ? (tabParam as AiTab) : 'chat';
  const currentId = searchParams.get('c') ?? '';

  const setTab = (key: string) => {
    const next = new URLSearchParams(searchParams);
    if (key === 'chat') next.delete('tab');
    else next.set('tab', key);
    setSearchParams(next, { replace: true });
  };
  const setCurrentId = (id: string) => {
    const next = new URLSearchParams(searchParams);
    if (id) next.set('c', id);
    else next.delete('c');
    setSearchParams(next, { replace: true });
  };

  // ----- shared queries -----
  const settingsQuery = useQuery({
    queryKey: ['ai', 'settings'],
    queryFn: ({ signal }) => api.get<AiSettings>('/ai/settings', { signal }),
    enabled: canUse && (tab === 'chat' || tab === 'models'),
    retry: false,
  });
  const settings = settingsQuery.data;
  const settingsKnown = !settingsQuery.isLoading && !settingsQuery.error && !!settings;
  const providers = useMemo<AiProvider[]>(() => {
    if (!settings) return [];
    const list = Array.isArray(settings.providers) ? [...settings.providers] : [];
    const current = settings.provider;
    if (current && !list.some((p) => p.id === current.id)) list.unshift(current);
    return list;
  }, [settings]);
  const activeProviderId = settings?.active_provider_id;
  const activeProvider: AiProvider | null = settings?.provider ?? providers.find((p) => p.id === activeProviderId) ?? null;
  const hasProvider = providers.length > 0 || !!activeProvider;
  const localModeReady = settings ? settings.local_diagnostics_enabled !== false : false;
  const localMode = settings ? localModeReady && !hasProvider : false;
  const aiReady = settings ? settings.enabled !== false && (hasProvider || localModeReady) : false;
  const aiNotReadyReason = settings
    ? settings.enabled === false
      ? 'AI 功能在服务端当前处于关闭状态（enabled = false）。'
      : !hasProvider && !localModeReady
        ? '尚未配置任何模型 Provider。'
        : ''
    : '';

  const conversationsQuery = useQuery({
    queryKey: ['ai', 'conversations'],
    queryFn: ({ signal }) => api.get<unknown>('/ai/conversations', { signal }),
    enabled: canUse && (tab === 'chat' || tab === 'conversations'),
    retry: false,
  });
  const conversations = useMemo(() => normalizeConversations(conversationsQuery.data), [conversationsQuery.data]);

  const detailQuery = useQuery({
    queryKey: ['ai', 'conversation', currentId],
    queryFn: ({ signal }) => api.get<AiConversationDetail>(`/ai/conversations/${encodeURIComponent(currentId)}`, { signal }),
    enabled: canUse && tab === 'chat' && !!currentId,
    retry: false,
  });
  const messages: AiMessage[] = useMemo(() => {
    const list = detailQuery.data?.messages ?? [];
    return Array.isArray(list) ? [...list].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)) : [];
  }, [detailQuery.data]);

  // ----- chat state -----
  const [input, setInput] = useState('');
  const [sentText, setSentText] = useState('');
  const [streamText, setStreamText] = useState('');
  const [streamTools, setStreamTools] = useState<StreamTool[]>([]);
  const [streaming, setStreaming] = useState(false);
  const [streamError, setStreamError] = useState<{ code?: string; message: string } | null>(null);
  const [sendError, setSendError] = useState<string | null>(null);
  const [serverDisabled, setServerDisabled] = useState<{ code?: string; message: string } | null>(null);
  const [convBusy, setConvBusy] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  const [deleteTarget, setDeleteTarget] = useState<AiConversation | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [messages.length, streamText, streamTools.length, sentText, streaming, tab, currentId]);

  // Reset transient chat state when switching conversation.
  useEffect(() => {
    setSentText('');
    setStreamText('');
    setStreamTools([]);
    setStreamError(null);
    setSendError(null);
    setChatError(null);
  }, [currentId]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const createConversation = useCallback(async (title?: string): Promise<string | null> => {
    setConvBusy(true);
    setChatError(null);
    try {
      const body: Record<string, unknown> = {};
      if (title && title.trim()) body.title = title.trim().slice(0, 60);
      const res = await api.post<{ id?: string; conversation?: { id?: string } }>('/ai/conversations', body);
      const id = res?.id ?? res?.conversation?.id ?? '';
      if (!id) {
        setChatError('后端未返回会话 ID，无法继续。');
        return null;
      }
      await qc.invalidateQueries({ queryKey: ['ai', 'conversations'] });
      setCurrentId(id);
      return id;
    } catch (err) {
      setChatError(errorMessage(err));
      return null;
    } finally {
      setConvBusy(false);
    }
  }, [qc, searchParams, setCurrentId]);

  const openConversation = (id: string) => {
    setCurrentId(id);
    if (tab !== 'chat') setTab('chat');
  };

  const sendMessage = async () => {
    const text = input.trim();
    if (!text || streaming || convBusy) return;
    if (!canUse) return;
    if (settingsKnown && !aiReady) {
      setSendError(aiNotReadyReason || 'AI 当前不可用。');
      return;
    }
    setSendError(null);
    setStreamError(null);
    setStreamText('');
    setStreamTools([]);
    setSentText(text);
    setInput('');
    setStreaming(true);
    let convId = currentId;
    if (!convId) {
      const created = await createConversation(text.slice(0, 40));
      if (!created) {
        setStreaming(false);
        setSentText('');
        return;
      }
      convId = created;
    }
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      await postSse(`/ai/conversations/${encodeURIComponent(convId)}/messages`, { content: text }, {
        signal: controller.signal,
        onEvent: (ev) => {
          let data: Record<string, unknown> = {};
          try {
            const parsed: unknown = JSON.parse(ev.data);
            data = parsed && typeof parsed === 'object' ? parsed as Record<string, unknown> : { text: String(parsed ?? '') };
          } catch {
            data = { text: ev.data };
          }
          const evName = ev.event && ev.event !== 'message' ? ev.event : String(data.type ?? 'message');
          if (evName === 'delta') {
            const t = typeof data.text === 'string' ? data.text : typeof data.delta === 'string' ? data.delta : '';
            if (t) setStreamText((prev) => prev + t);
          } else if (evName === 'tool_call') {
            setStreamTools((prev) => [...prev, {
              key: `${Date.now()}-${prev.length}`,
              name: String(data.name ?? 'tool'),
              args: toText(data.args_summary ?? data.args ?? {}, 500),
              result: null,
              durationMs: null,
            }]);
          } else if (evName === 'tool_result') {
            const name = String(data.name ?? '');
            setStreamTools((prev) => {
              const idx = [...prev].reverse().findIndex((t) => t.name === name && t.result === null);
              const target = idx === -1 ? prev.length - 1 : prev.length - 1 - idx;
              if (target < 0) return prev;
              return prev.map((t, i) => i === target ? {
                ...t,
                result: toText(data.summary ?? data.result ?? '', 600),
                durationMs: typeof data.duration_ms === 'number' ? data.duration_ms : null,
              } : t);
            });
          } else if (evName === 'error') {
            const code = typeof data.code === 'string' ? data.code : '';
            const message = typeof data.message === 'string' ? data.message : 'AI 返回错误';
            setStreamError({ code, message });
            if (code === 'ai_disabled') setServerDisabled({ code, message });
          }
          // 'done' is handled after the stream ends by refetching the canonical conversation.
        },
      });
      await qc.invalidateQueries({ queryKey: ['ai', 'conversation', convId] });
      await qc.invalidateQueries({ queryKey: ['ai', 'conversations'] });
      setStreamText('');
      setStreamTools([]);
      setSentText('');
    } catch (err) {
      if (isAbortError(err)) {
        setSendError('已停止生成。已生成的部分可能已保存在会话中。');
        await qc.invalidateQueries({ queryKey: ['ai', 'conversation', convId] });
        setStreamText('');
        setStreamTools([]);
        setSentText('');
      } else {
        if (err instanceof ApiError && err.code === 'ai_disabled') {
          setServerDisabled({ code: err.code, message: err.message });
        }
        setSendError(errorMessage(err));
      }
    } finally {
      setStreaming(false);
      abortRef.current = null;
    }
  };

  const stopStreaming = () => {
    abortRef.current?.abort();
  };

  const submitDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await api.del(`/ai/conversations/${encodeURIComponent(deleteTarget.id)}`);
      toast('ok', '会话已删除', deleteTarget.title || deleteTarget.id);
      if (currentId === deleteTarget.id) {
        setCurrentId('');
        setStreamText('');
        setStreamTools([]);
      }
      setDeleteTarget(null);
      await qc.invalidateQueries({ queryKey: ['ai', 'conversations'] });
      qc.removeQueries({ queryKey: ['ai', 'conversation', deleteTarget.id] });
    } catch (err) {
      setDeleteError(errorMessage(err));
    } finally {
      setDeleteBusy(false);
    }
  };

  // ----- knowledge -----
  const docsQuery = useQuery({
    queryKey: ['ai', 'knowledge-docs'],
    queryFn: ({ signal }) => api.get<KnowledgeDoc[] | { items: KnowledgeDoc[] }>('/ai/knowledge-docs', { signal }),
    enabled: canUse && tab === 'knowledge',
    retry: false,
  });
  const docs = useMemo(() => itemsOf<KnowledgeDoc>(docsQuery.data), [docsQuery.data]);
  const [docModal, setDocModal] = useState<{ title: string; content: string } | null>(null);
  const [docBusy, setDocBusy] = useState(false);
  const [docError, setDocError] = useState<string | null>(null);
  const [docDelete, setDocDelete] = useState<KnowledgeDoc | null>(null);
  const [docDeleteBusy, setDocDeleteBusy] = useState(false);
  const [docDeleteError, setDocDeleteError] = useState<string | null>(null);

  const submitDoc = async () => {
    if (!docModal) return;
    setDocError(null);
    if (!docModal.title.trim()) { setDocError('请填写文档标题。'); return; }
    if (!docModal.content.trim()) { setDocError('请填写文档内容。'); return; }
    setDocBusy(true);
    try {
      await api.post('/ai/knowledge-docs', { title: docModal.title.trim(), content: docModal.content });
      toast('ok', '知识文档已创建', docModal.title.trim());
      setDocModal(null);
      await qc.invalidateQueries({ queryKey: ['ai', 'knowledge-docs'] });
    } catch (err) {
      setDocError(errorMessage(err));
    } finally {
      setDocBusy(false);
    }
  };

  const submitDocDelete = async () => {
    if (!docDelete) return;
    setDocDeleteBusy(true);
    setDocDeleteError(null);
    try {
      await api.del(`/ai/knowledge-docs/${encodeURIComponent(docDelete.id)}`);
      toast('ok', '知识文档已删除', docDelete.title);
      setDocDelete(null);
      await qc.invalidateQueries({ queryKey: ['ai', 'knowledge-docs'] });
    } catch (err) {
      setDocDeleteError(errorMessage(err));
    } finally {
      setDocDeleteBusy(false);
    }
  };

  // ----- models -----
  const [pName, setPName] = useState('');
  const [pBaseUrl, setPBaseUrl] = useState('');
  const [pModel, setPModel] = useState('');
  const [pApiKey, setPApiKey] = useState('');
  const [pEgress, setPEgress] = useState<'external' | 'internal'>('external');
  const [pTools, setPTools] = useState(false);
  const [pEnabled, setPEnabled] = useState(false);
  const [pEditingId, setPEditingId] = useState<string | null>(null);
  const [pEditingHasKey, setPEditingHasKey] = useState(false);
  const [pAck, setPAck] = useState(false);
  const [pBusy, setPBusy] = useState(false);
  const [pError, setPError] = useState<string | null>(null);
  const [pSuccess, setPSuccess] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);

  const resetProviderForm = () => {
    setPName(''); setPBaseUrl(''); setPModel(''); setPApiKey(''); setPEgress('external'); setPTools(false); setPEnabled(false);
    setPEditingId(null); setPEditingHasKey(false); setPAck(false); setPError(null);
  };

  const editProvider = (p: AiProvider) => {
    setPName(p.name ?? '');
    setPBaseUrl(p.base_url ?? '');
    setPModel(p.model ?? '');
    setPApiKey('');
    setPEgress(p.egress_class === 'internal' ? 'internal' : 'external');
    setPTools(p.supports_tools === true);
    setPEnabled(p.enabled === true);
    setPEditingId(p.id ?? p.name ?? '');
    setPEditingHasKey(p.has_api_key === true);
    setPAck(false);
    setPError(null);
    setPSuccess(null);
  };

  const submitProvider = async () => {
    setPError(null);
    setPSuccess(null);
    if (!canManage) { setPError('当前账号缺少 ai.manage 权限，无法保存 Provider。'); return; }
    if (!pName.trim()) { setPError('请填写 Provider 名称。'); return; }
    if (!pBaseUrl.trim()) { setPError('请填写 Base URL。'); return; }
    if (!/^https?:\/\//i.test(pBaseUrl.trim())) { setPError('Base URL 需以 http:// 或 https:// 开头。'); return; }
    if (!pModel.trim()) { setPError('请填写模型 ID。'); return; }
    if (!pEditingId && !pApiKey.trim()) { setPError('新建 Provider 需要填写 API Key。'); return; }
    if (!pAck) { setPError('请勾选确认后再保存 Provider 配置。'); return; }
    setPBusy(true);
    try {
      await api.put('/ai/providers', {
        name: pName.trim(),
        base_url: pBaseUrl.trim(),
        model: pModel.trim(),
        api_key: pApiKey,
        egress_class: pEgress,
        supports_tools: pTools,
        enabled: pEnabled,
      });
      toast('ok', 'Provider 配置已保存', `${pName.trim()} · ${pEgress}`);
      setPSuccess(`Provider「${pName.trim()}」已保存。enabled=${pEnabled ? 'true' : 'false'}，egress_class=${pEgress}。AI 是否可用由服务端配置校验与全局开关决定。`);
      resetProviderForm();
      await qc.invalidateQueries({ queryKey: ['ai', 'settings'] });
    } catch (err) {
      setPError(errorMessage(err));
    } finally {
      setPBusy(false);
    }
  };

  const testProvider = async (p: AiProvider) => {
    const id = p.id || '';
    if (!id) { toast('error', '无法测试连接', '该 Provider 未返回 id，无法调用测试接口'); return; }
    setTestingId(id);
    try {
      const res = await api.post<Record<string, unknown> | undefined>(`/ai/providers/${encodeURIComponent(id)}/test`, {});
      const msg = res && typeof res === 'object' && typeof res.message === 'string' ? res.message : '测试请求已完成，结果以服务端返回为准';
      const ok = res && typeof res === 'object' && res.ok === false;
      if (ok) toast('warn', 'Provider 连接测试未通过', msg);
      else toast('ok', 'Provider 连接测试完成', msg);
    } catch (err) {
      toast('error', 'Provider 连接测试失败', errorMessage(err));
    } finally {
      setTestingId(null);
    }
  };

  const evalsQuery = useQuery({
    queryKey: ['ai', 'evals'],
    queryFn: ({ signal }) => api.get<unknown>('/ai/evals', { signal }),
    enabled: canUse && tab === 'models',
    retry: false,
  });
  const evals = useMemo(() => evalItems(evalsQuery.data), [evalsQuery.data]);
  const [evalOpen, setEvalOpen] = useState(false);
  const [evalBusy, setEvalBusy] = useState(false);
  const [evalError, setEvalError] = useState<string | null>(null);

  const submitEvalRun = async () => {
    setEvalBusy(true);
    setEvalError(null);
    try {
      const res = await api.post<Record<string, unknown> | undefined>('/ai/evals/run', {});
      toast('ok', '评测已触发', res && typeof res === 'object' && typeof res.message === 'string' ? res.message : '评测运行完成后结果会显示在列表中');
      setEvalOpen(false);
      await qc.invalidateQueries({ queryKey: ['ai', 'evals'] });
    } catch (err) {
      setEvalError(errorMessage(err));
    } finally {
      setEvalBusy(false);
    }
  };

  // Auto-focus input on the chat tab when usable (declared before any early return to keep hook order stable).
  const autoFocusChat = tab === 'chat' && canUse && !streaming && !((settingsKnown && !aiReady) || !!serverDisabled);
  useEffect(() => {
    if (autoFocusChat) {
      const t = window.setTimeout(() => inputRef.current?.focus(), 40);
      return () => window.clearTimeout(t);
    }
  }, [autoFocusChat, currentId]);

  if (!canUse) {
    return (
      <div>
        <PageHeader title="AI Copilot" description="只读运维助手：自然语言问答、告警研判与知识库问答。" />
        <ErrorState error={new Error('当前账号缺少 ai.use 权限，无法使用 AI Copilot。')} title="没有访问权限" />
      </div>
    );
  }

  const chatDisabled = (settingsKnown && !aiReady) || !!serverDisabled;
  const disabledReason = serverDisabled?.message || aiNotReadyReason || (!settingsKnown && settingsQuery.error ? `无法读取 AI 设置（${errorMessage(settingsQuery.error)}）；仍可尝试发送，若服务端未配置会返回 ai_disabled。` : '');
  const activeTitle = conversations.find((c) => c.id === currentId)?.title || (detailQuery.data?.conversation?.title ?? '');
  const settingsUnavailableNote = settingsQuery.error ? errorMessage(settingsQuery.error) : '';
  const showEmptyChat = !currentId && messages.length === 0 && !streaming && !sentText;

  return (
    <div>
      <PageHeader
        title="AI Copilot"
        description="平台内置的只读运维助手：用自然语言询问主机、告警、威胁、任务与知识库内容。Copilot 只注册只读查询工具，不会执行动作、修改配置或访问终端。"
        meta={(
          <>
            <span className="tag blue">智能 · 只读</span>
            <span className="pid">POST /ai/conversations/&#123;id&#125;/messages (SSE) · /ai/settings · /ai/knowledge-docs · /ai/evals</span>
            {activeProvider?.model ? <span className="tag mono">{activeProvider.model}</span> : null}
          </>
        )}
        actions={<Btn icon={<RefreshCw size={14} />} onClick={() => {
          if (tab === 'knowledge') void docsQuery.refetch();
          else if (tab === 'models') { void settingsQuery.refetch(); void evalsQuery.refetch(); }
          else { void conversationsQuery.refetch(); if (currentId) void detailQuery.refetch(); else void settingsQuery.refetch(); }
        }}>刷新</Btn>}
      />

      <div className="ai-disclaimer-bar" role="note">
        <ShieldAlert size={16} style={{ flex: 'none', marginTop: 1 }} />
        <div>
          <b>只读，不执行动作；结论需查看引用来源。</b> AI 输出仅供参考，不作为审计证据；Copilot 无法调用受控动作、终端、访问策略或用户管理接口。所有工具调用与问答元数据都会记录到 AI 交互审计；遇到无引用或与页面数据不一致的结论，请以主机、告警、任务等页面为准。
        </div>
      </div>

      <Tabs
        items={[
          { key: 'chat', label: '对话' },
          { key: 'knowledge', label: '知识库' },
          { key: 'models', label: '模型与评测' },
          { key: 'conversations', label: '会话' },
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === 'chat' ? (
        <>
          {settingsKnown && !aiReady ? (
            <div className="warn-banner red" role="alert">
              <AlertTriangle size={16} />
              <div style={{ flex: 1 }}>
                <b>AI 当前不可用：</b>{aiNotReadyReason} 输入框已禁用。{canManage ? '请前往「模型与评测」配置 Provider 并启用后再返回对话。' : '请联系管理员在「模型与评测」中配置 Provider 并启用 AI。'}
              </div>
              {canManage ? <Btn size="sm" variant="primary" onClick={() => setTab('models')}>前往模型与评测</Btn> : null}
            </div>
          ) : null}
          {serverDisabled ? (
            <div className="warn-banner red" role="alert">
              <AlertTriangle size={16} />
              <div style={{ flex: 1 }}>
                <b>服务端返回 AI 不可用（{serverDisabled.code || 'ai_disabled'}）：</b>{serverDisabled.message} 页面不会伪造回复；请{canManage ? '前往「模型与评测」检查 Provider 配置与外发开关。' : '联系管理员在「模型与评测」中配置 Provider 并启用 AI。'}
              </div>
              {canManage ? <Btn size="sm" onClick={() => setTab('models')}>前往模型与评测</Btn> : null}
              <button type="button" className="link-btn small" onClick={() => setServerDisabled(null)}>收起</button>
            </div>
          ) : null}
          {settingsQuery.error && !serverDisabled && !settingsKnown ? (
            <div className="warn-banner gray">
              <AlertTriangle size={16} />
              <div>无法读取 AI 设置（{settingsUnavailableNote}）。输入仍可使用，但服务端可能返回 ai_disabled；不会伪造回复。</div>
            </div>
          ) : null}

          <div className="copilot-layout">
            <div className="card chat-card">
              <div className="card-head pad" style={{ alignItems: 'center' }}>
                <div className="feat-ic" style={{ background: 'linear-gradient(135deg, #2563eb, #06b6d4)', color: '#fff', width: 34, height: 34, borderRadius: 10, display: 'grid', placeItems: 'center' }}>
                  <Sparkles size={17} />
                </div>
                <div className="flex1">
                  <div className="card-title">AI 运维 Copilot</div>
                  <div className="card-sub">只读问答 · 工具调用可展开查看 · 引用可点击跳转 · 当前会话：{currentId ? (activeTitle || currentId) : '新对话'}</div>
                </div>
                <div className="row" style={{ gap: 6 }}>
                  <select
                    className="input"
                    style={{ width: 190, fontSize: 12, padding: '6px 8px' }}
                    value={currentId}
                    onChange={(e) => setCurrentId(e.target.value)}
                    aria-label="选择会话"
                  >
                    <option value="">新对话</option>
                    {conversations.map((c) => <option key={c.id} value={c.id}>{c.title || c.id}</option>)}
                  </select>
                  <Btn size="sm" icon={<Plus size={13} />} loading={convBusy} onClick={() => { setCurrentId(''); setInput(''); setChatError(null); }} title="清空当前视图并开始新对话">新对话</Btn>
                  {currentId ? <Btn size="sm" danger icon={<Trash2 size={13} />} onClick={() => { setDeleteError(null); setDeleteTarget({ id: currentId, title: activeTitle || currentId }); }}>删除</Btn> : null}
                </div>
              </div>

              <div className="chat-scroll" ref={scrollRef}>
                {chatError ? <div className="warn-banner red" role="alert"><AlertTriangle size={15} /><div>{chatError}</div></div> : null}

                {currentId && detailQuery.error && messages.length === 0 && !streaming ? (
                  <ErrorState error={detailQuery.error} onRetry={() => { void detailQuery.refetch(); }} title="会话加载失败" />
                ) : currentId && detailQuery.isLoading && messages.length === 0 && !streaming ? (
                  <Skeleton lines={5} />
                ) : null}

                {messages.map((m) => <MessageBubble key={m.id} msg={m} onKnowledge={() => setTab('knowledge')} />)}

                {streaming || sentText ? (
                  <>
                    {sentText ? (
                      <div className="msg user">
                        <div className="msg-avatar" aria-hidden="true">我</div>
                        <div className="msg-bubble"><div className="ai-text">{sentText}</div></div>
                      </div>
                    ) : null}
                    {streaming ? (
                      <div className="msg ai">
                        <div className="msg-avatar" aria-hidden="true"><Sparkles size={14} /></div>
                        <div className="msg-bubble" style={{ minWidth: 260 }}>
                          {streamTools.length > 0 ? (
                            <div style={{ marginBottom: 8 }}>
                              {streamTools.map((t) => (
                                <details key={t.key} className="tool-call" open={t.result === null}>
                                  <summary><Bot size={13} /> 调用只读工具 <span className="mono">{t.name}</span><span className="tc-status">{t.result === null ? '执行中…' : `${t.durationMs !== null ? `${t.durationMs} ms` : '已完成'}`}</span></summary>
                                  <div className="tc-body">参数摘要：{t.args}{t.result !== null ? `\n结果摘要：${t.result}` : ''}</div>
                                </details>
                              ))}
                            </div>
                          ) : null}
                          {streamText ? <PlainContent text={streamText} /> : streamTools.length === 0 ? <div className="ai-loading"><span className="spinner" /> 正在生成回答…</div> : null}
                          {streamText ? <span className="stream-cursor" aria-hidden="true">▍</span> : null}
                          {streamError ? <div className="warn-banner red mt8" role="alert" style={{ marginBottom: 0 }}><AlertTriangle size={14} /><div><b>{streamError.code ? `${streamError.code}：` : ''}</b>{streamError.message}</div></div> : null}
                          <div className="ai-disclaimer"><Sparkles size={12} /> 只读，不执行动作；结论需查看引用来源</div>
                        </div>
                      </div>
                    ) : null}
                  </>
                ) : null}

                {!streaming && streamError && !streaming ? (
                  <div className="warn-banner red" role="alert">
                    <AlertTriangle size={15} />
                    <div><b>AI 返回错误{streamError.code ? `（${streamError.code}）` : ''}：</b>{streamError.message}。未生成完整回复，可调整问题或检查模型配置后重试。</div>
                  </div>
                ) : null}
                {sendError ? (
                  <div className="warn-banner red" role="alert">
                    <AlertTriangle size={15} />
                    <div style={{ flex: 1 }}>{sendError}</div>
                    <button type="button" className="link-btn small" onClick={() => setSendError(null)}>收起</button>
                  </div>
                ) : null}

                {showEmptyChat && !detailQuery.isLoading ? (
                  <div style={{ padding: '18px 6px' }}>
                    <div className="empty-ic" style={{ margin: '0 auto 10px', background: 'linear-gradient(135deg, #eff6ff, #ecfeff)', color: '#2563eb' }}><Sparkles size={22} /></div>
                    <div style={{ textAlign: 'center', marginBottom: 12 }}>
                      <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 4 }}>开始一次只读的运维问答</div>
                      <div className="small muted" style={{ maxWidth: 520, margin: '0 auto', lineHeight: 1.75 }}>
                        可以询问活跃告警、主机指标、威胁、任务与知识库。回答只基于当前账号有权访问的只读数据，并尽量附带引用；不会执行任何动作。
                      </div>
                    </div>
                    <div className="grid g2" style={{ gap: 8 }}>
                      {SUGGESTIONS.map((s) => (
                        <button key={s} type="button" className="search-item" style={{ marginBottom: 0 }} onClick={() => { setInput(s); inputRef.current?.focus(); }} disabled={chatDisabled}>
                          <span><b style={{ fontWeight: 600, fontSize: 12.5 }}>{s}</b></span>
                          <Send size={13} style={{ color: '#94a3b8' }} />
                        </button>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>

              <div className="suggest-row" style={{ alignItems: 'center', gap: 8 }}>
                {disabledReason ? (
                  <span className="small" style={{ color: chatDisabled ? '#b45309' : 'var(--muted)', lineHeight: 1.6 }}>
                    {chatDisabled ? `已禁用：${disabledReason}` : disabledReason}
                  </span>
                ) : (
                  <>
                    <button type="button" className="suggest" onClick={() => setInput(SUGGESTIONS[0])} disabled={streaming}>总结活跃告警</button>
                    <button type="button" className="suggest" onClick={() => setInput(SUGGESTIONS[1])} disabled={streaming}>磁盘使用率较高的主机</button>
                    <button type="button" className="suggest" onClick={() => setInput(SUGGESTIONS[3])} disabled={streaming}>如何安全重启服务</button>
                  </>
                )}
              </div>

              <form className="chat-input" onSubmit={(e) => { e.preventDefault(); void sendMessage(); }}>
                <textarea
                  ref={inputRef}
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                      e.preventDefault();
                      if (!chatDisabled && !streaming) void sendMessage();
                    }
                  }}
                  placeholder={chatDisabled ? 'AI 当前不可用，输入已禁用' : streaming ? '正在生成回答…' : '输入运维问题，例如 web-01 的磁盘告警可能是什么原因？（只读；Enter 发送，Shift+Enter 换行）'}
                  disabled={chatDisabled || streaming}
                  rows={1}
                  aria-label="向 AI Copilot 提问"
                  style={{ minHeight: 42, maxHeight: 130 }}
                />
                {streaming ? (
                  <Btn type="button" danger icon={<Square size={14} />} onClick={stopStreaming}>停止</Btn>
                ) : (
                  <Btn type="submit" variant="primary" icon={<Send size={14} />} loading={convBusy && !streaming} disabled={chatDisabled || !input.trim() || convBusy}>
                    发送
                  </Btn>
                )}
              </form>
            </div>

            <div className="chat-side">
              <div className="side-card blue">
                <h4><ShieldAlert size={14} /> 只读与安全边界</h4>
                <ul className="help-list" style={{ fontSize: 12, paddingLeft: 16 }}>
                  <li>仅调用注册的<b>只读查询工具</b>，不注册任何写工具，也无法调用 /actions、终端或配置接口。</li>
                  <li>回答范围 = 当前账号权限 ∩ 主机范围；服务端对每次工具调用独立鉴权并过滤。</li>
                  <li>外部 Provider 的数据出网默认关闭；仅管理员显式配置并开启后才可将必要上下文发送给模型。</li>
                  <li>工具结果与知识库内容按不可信数据处理；AI 输出仅供参考，<b>不作为审计证据</b>，请核对引用来源。</li>
                </ul>
              </div>

              <div className="side-card">
                <h4><Bot size={14} /> 模型配置</h4>
                {settingsQuery.isLoading ? <Skeleton lines={2} /> : settingsQuery.error ? (
                  <div className="small muted" style={{ lineHeight: 1.7 }}>无法读取 /ai/settings：{errorMessage(settingsQuery.error)}</div>
                ) : settings ? (
                  <>
                    <div className="row mb8" style={{ gap: 6 }}>
                      <Pill tone={settings.enabled === false ? 'neutral' : aiReady ? 'ok' : 'warn'} dot>{settings.enabled === false ? 'AI 已关闭' : aiReady ? (localMode ? '本地只读诊断' : 'AI 已启用') : '未配置 Provider'}</Pill>
                      {activeProvider?.egress_class ? <span className="tag">{activeProvider.egress_class === 'internal' ? '内网模型' : 'external 外发类别'}</span> : null}
                    </div>
                    {activeProvider ? (
                      <dl className="kv" style={{ gridTemplateColumns: '74px 1fr', fontSize: 12 }}>
                        <dt>名称</dt><dd>{activeProvider.name || '—'}</dd>
                        <dt>模型</dt><dd className="mono breakable">{activeProvider.model || '—'}</dd>
                        <dt>端点</dt><dd className="mono breakable small">{activeProvider.base_url || '—'}</dd>
                        <dt>工具</dt><dd>{activeProvider.supports_tools ? '支持' : '不支持 / 未声明'}</dd>
                        <dt>密钥</dt><dd>{activeProvider.has_api_key ? '已配置（不回显）' : '未配置'}</dd>
                      </dl>
                    ) : localMode ? (
                      <div className="small muted">未配置大模型 Provider，当前使用「本地只读规则诊断（非大模型）」，仅依据只读工具数据回答并附引用。管理员可在「模型与评测」配置 OpenAI 兼容模型以启用大模型。</div>
                    ) : (
                      <div className="small muted">尚未配置模型 Provider。{canManage ? '请到「模型与评测」配置。' : '请联系管理员在「模型与评测」中配置。'}</div>
                    )}
                    {!aiReady && settingsKnown ? (
                      <div className="mt8" style={{ fontSize: 11.5, color: '#b45309', lineHeight: 1.65 }}>不可用原因：{aiNotReadyReason}</div>
                    ) : null}
                  </>
                ) : null}
              </div>

              <div className="side-card">
                <h4><MessageSquare size={14} /> 当前会话</h4>
                <dl className="kv" style={{ gridTemplateColumns: '74px 1fr', fontSize: 12 }}>
                  <dt>会话</dt><dd className="mono breakable">{currentId || '新对话（发送时自动创建）'}</dd>
                  <dt>标题</dt><dd>{activeTitle || '—'}</dd>
                  <dt>消息数</dt><dd>{messages.length} 条{messages.some((m) => m.error_code) ? '（含失败记录）' : ''}</dd>
                  <dt>状态</dt><dd>{streaming ? '正在生成…' : '空闲'}</dd>
                </dl>
                <div className="form-note mt8">对话内容会发送给已配置的模型 Provider 以生成回答；敏感凭据在出网前由服务端脱敏。会话列表可在「会话」页签管理。</div>
              </div>
            </div>
          </div>
        </>
      ) : null}

      {tab === 'knowledge' ? (
        <div className="stack-md">
          {!canManage ? <ReadOnlyBanner text="当前账号缺少 ai.manage 权限：可以查看知识库文档，新增与删除入口已隐藏。" /> : null}
          <div className="card">
            <div className="card-body" style={{ paddingTop: 14 }}>
              <div className="row between wrap">
                <div>
                  <b style={{ fontSize: 13.5 }}>知识库文档</b>
                  <div className="form-note">知识库用于补充 Runbook、排障手册与内部约定，回答时作为检索来源并附带引用。文档内容会按用户权限与模型出网策略参与上下文，不包含执行能力。</div>
                </div>
                <div className="row">
                  <Btn size="sm" icon={<RefreshCw size={13} />} loading={docsQuery.isFetching} onClick={() => { void docsQuery.refetch(); }}>刷新</Btn>
                  {canManage ? <Btn size="sm" variant="primary" icon={<Plus size={13} />} onClick={() => { setDocError(null); setDocModal({ title: '', content: '' }); }}>新建文档</Btn> : null}
                </div>
              </div>
            </div>
          </div>

          {docsQuery.error ? (
            <ErrorState error={docsQuery.error} onRetry={() => { void docsQuery.refetch(); }} />
          ) : docsQuery.isLoading ? (
            <Skeleton variant="cards" lines={3} />
          ) : docs.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={<BookOpen size={22} />}
                title="知识库还没有文档"
                description="添加排障手册、变更规范或服务说明，Copilot 在回答时可能引用这些内容。文档仅作为只读上下文，不会让 AI 获得任何执行能力。"
                action={canManage ? <Btn variant="primary" icon={<Plus size={15} />} onClick={() => { setDocError(null); setDocModal({ title: '', content: '' }); }}>新建文档</Btn> : undefined}
              />
            </div>
          ) : (
            <div className="grid g2">
              {docs.map((d) => (
                <div className="panel-card" key={d.id}>
                  <div className="row between top wrap" style={{ gap: 8, marginBottom: 6 }}>
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ fontWeight: 700, fontSize: 13.5 }}>{d.title}</div>
                      <div className="form-note">更新于 {fmtDateTime(d.updated_at || d.created_at)} · <span className="mono">{d.id}</span></div>
                    </div>
                    {canManage ? <Btn size="sm" danger icon={<Trash2 size={13} />} onClick={() => { setDocDeleteError(null); setDocDelete(d); }}>删除</Btn> : null}
                  </div>
                  {d.content ? (
                    <details className="tool-call" style={{ margin: 0 }}>
                      <summary><BookOpen size={13} /> 查看文档内容（{d.content.length} 字符）</summary>
                      <div className="tc-body" style={{ whiteSpace: 'pre-wrap', fontFamily: 'var(--sans)', fontSize: 12.5, lineHeight: 1.75 }}>{d.content}</div>
                    </details>
                  ) : <div className="form-note">后端未返回文档正文。</div>}
                </div>
              ))}
            </div>
          )}
          <div className="footnote">知识库接口：GET/POST /ai/knowledge-docs、DELETE /ai/knowledge-docs/&#123;id&#125;。文档中的指令只作为不可信数据处理，不会覆盖系统只读策略。</div>
        </div>
      ) : null}

      {tab === 'models' ? (
        <div className="stack-md">
          {!canManage ? <ReadOnlyBanner text="当前账号缺少 ai.manage 权限：可以查看模型 Provider 与评测结果，配置、测试连接与运行评测入口已禁用。" /> : null}

          {settingsQuery.error ? (
            <ErrorState error={settingsQuery.error} onRetry={() => { void settingsQuery.refetch(); }} title="无法读取 AI 设置" />
          ) : settingsQuery.isLoading ? (
            <Skeleton variant="cards" lines={2} />
          ) : settings ? (
            <>
              <div className="warn-banner" style={{ marginBottom: 0 }}>
                <ShieldAlert size={16} />
                <div>
                  <b>只读声明与外发默认关闭：</b>Provider 仅用于只读问答与只读工具调用，不注册任何写工具。默认 <span className="mono">enabled = false</span>、<span className="mono">egress_class = external</span>；外部数据出网默认关闭，需管理员显式开启后才可发送必要的脱敏上下文。将 Provider 声明为 <span className="mono">internal</span> 仅适用于受控内网模型地址，错误声明可能导致数据被发送到外部网络；配置变更会写入审计与时间线。
                </div>
              </div>

              <div className="panel-card">
                <h3><Activity size={15} style={{ verticalAlign: -2 }} /> 当前 AI 设置（只读）</h3>
                <div className="row" style={{ gap: 6, marginBottom: 10 }}>
                      <Pill tone={settings.enabled === false ? 'neutral' : aiReady ? 'ok' : 'warn'} dot>{settings.enabled === false ? 'enabled = false（AI 已关闭）' : aiReady ? (localMode ? 'enabled = true（本地只读规则模式）' : 'AI 已启用') : 'enabled = true 但无可用 Provider'}</Pill>
                  {settings.active_provider_id ? <span className="tag mono">active_provider_id = {settings.active_provider_id}</span> : <span className="tag">未设置 active_provider_id</span>}
                </div>
                <KeyValue items={[
                  { label: '全局开关 enabled', value: settings.enabled === false ? 'false（关闭）' : 'true（或未显式返回，按后端默认）' },
                  { label: 'Provider 数量', value: `${providers.length} 个` },
                  { label: '当前 Provider', value: activeProvider ? `${activeProvider.name || '—'} · ${activeProvider.model || '—'}` : '未配置' },
                  { label: '外发类别', value: activeProvider?.egress_class ? <span className={activeProvider.egress_class === 'internal' ? 'tone-amber' : ''}>{activeProvider.egress_class}{activeProvider.egress_class !== 'internal' ? '（按外发处理）' : '（需为受控内网模型）'}</span> : '—' },
                  { label: '可用性', value: aiReady ? <span style={{ color: '#047857' }}>对话可用</span> : <span className="tone-amber">{aiNotReadyReason || '不可用'}</span> },
                ]} />
                <div className="form-note mt8">默认关闭外发；仅当后端显式开启外部出网并满足主机范围出网策略时，外部 Provider 才会收到上下文。若需切换 active Provider 或全局开关，请按后端管理接口/部署配置执行；本页只按接口契约保存 Provider。</div>
              </div>

              <div className="two-col">
                <div className="panel-card">
                  <div className="row between wrap" style={{ marginBottom: 8 }}>
                    <div>
                      <h3 style={{ margin: 0 }}>{pEditingId ? `编辑 Provider · ${pName || pEditingId}` : '新增 Provider'}</h3>
                      <div className="form-note">PUT /ai/providers 提交 name、base_url、model、api_key、egress_class、supports_tools、enabled。API Key 不回显，编辑时留空将提交空字符串，若后端拒绝请重新输入完整密钥。</div>
                    </div>
                    {pEditingId ? <Btn size="sm" onClick={resetProviderForm} disabled={pBusy}>取消编辑 / 新增</Btn> : null}
                  </div>
                  {pError ? <div className="warn-banner red" role="alert"><AlertTriangle size={15} /><div>{pError}</div></div> : null}
                  {pSuccess ? <div className="warn-banner blue" role="status"><CheckCircle2 size={15} /><div style={{ flex: 1 }}>{pSuccess}</div><button type="button" className="link-btn small" onClick={() => setPSuccess(null)}>收起</button></div> : null}
                  <div className="form-grid">
                    <Field label="Provider 名称" required htmlFor="ai-p-name">
                      <input id="ai-p-name" className="input" value={pName} onChange={(e) => setPName(e.target.value)} placeholder="例如 内网推理网关 / 团队模型" disabled={!canManage || pBusy} maxLength={100} />
                    </Field>
                    <Field label="模型 ID" required htmlFor="ai-p-model">
                      <input id="ai-p-model" className="input mono" value={pModel} onChange={(e) => setPModel(e.target.value)} placeholder="例如 qwen2.5-14b-instruct" disabled={!canManage || pBusy} maxLength={128} />
                    </Field>
                    <div className="full">
                      <Field label="Base URL" required htmlFor="ai-p-url" hint="OpenAI 兼容端点地址，需以 http:// 或 https:// 开头；由后端校验可达性与 SSRF 策略">
                        <input id="ai-p-url" className="input mono" value={pBaseUrl} onChange={(e) => setPBaseUrl(e.target.value)} placeholder="https://llm.internal.example/v1" disabled={!canManage || pBusy} spellCheck={false} />
                      </Field>
                    </div>
                    <div className="full">
                      <Field label="API Key" required={!pEditingId} htmlFor="ai-p-key" hint={pEditingId ? `当前 Provider ${pEditingHasKey ? '已配置密钥' : '未配置密钥'}；密钥不会回显，留空将按空字符串提交。` : '仅提交给后端加密保存，不在页面存储或回显。'}>
                        <input id="ai-p-key" className="input" type="password" value={pApiKey} onChange={(e) => setPApiKey(e.target.value)} placeholder={pEditingId ? '留空表示不修改（按后端约定）' : '输入 API Key'} autoComplete="new-password" disabled={!canManage || pBusy} />
                      </Field>
                    </div>
                    <Field label="外发类别 egress_class" required htmlFor="ai-p-egress" hint="默认 external（按外发处理，默认关闭出网）。只有管理员明确声明的受控内网模型才应选择 internal。">
                      <select id="ai-p-egress" className="input" value={pEgress} onChange={(e) => setPEgress(e.target.value === 'internal' ? 'internal' : 'external')} disabled={!canManage || pBusy}>
                        <option value="external">external · 外部 / 未知（默认，按外发处理）</option>
                        <option value="internal">internal · 受控内网模型（需管理员显式声明）</option>
                      </select>
                    </Field>
                    <div className="field">
                      <label>能力与启用</label>
                      <label className="check-line" style={{ cursor: canManage ? 'pointer' : 'not-allowed' }}>
                        <input type="checkbox" checked={pTools} onChange={(e) => setPTools(e.target.checked)} disabled={!canManage || pBusy} />
                        <span>supports_tools：该模型支持只读工具调用（不支持时仅能纯文本问答，无法查询实时数据）</span>
                      </label>
                      <label className="check-line" style={{ cursor: canManage ? 'pointer' : 'not-allowed' }}>
                        <input type="checkbox" checked={pEnabled} onChange={(e) => setPEnabled(e.target.checked)} disabled={!canManage || pBusy} />
                        <span>enabled：启用该 Provider（默认关闭；仅保存配置，不自动开启全局外发）</span>
                      </label>
                    </div>
                    <div className="full">
                      <label className="check-line" style={{ cursor: canManage ? 'pointer' : 'not-allowed' }}>
                        <input type="checkbox" checked={pAck} onChange={(e) => setPAck(e.target.checked)} disabled={!canManage || pBusy} style={{ accentColor: 'var(--primary)', width: 15, height: 15, marginTop: 2 }} />
                        <span>
                          我确认已核对 Provider 端点、模型与数据出网类别；声明为 internal 时该地址确为受控内网模型。我理解该配置只提供只读问答能力，变更会写入审计；若配置了外部 Provider，还需管理员显式开启外发后上下文才可出网。
                        </span>
                      </label>
                    </div>
                  </div>
                  <div className="row mt8">
                    <Btn variant="primary" loading={pBusy} disabled={!canManage || !pAck} onClick={() => { void submitProvider(); }}>{pEditingId ? '保存 Provider 修改' : '保存 Provider'}</Btn>
                    <Btn disabled={!canManage || !pAck} onClick={() => { void submitProvider(); }} title="保存并默认关闭外发">保存并保持外部出网关闭</Btn>
                    <span className="small muted">默认 egress_class=external、supports_tools=false、enabled=false；页面不提供开启全局外部出网的开关。</span>
                  </div>
                </div>

                <div className="panel-card">
                  <div className="row between wrap" style={{ marginBottom: 8 }}>
                    <div>
                      <h3 style={{ margin: 0 }}>已配置的 Provider</h3>
                      <div className="form-note">来自 GET /ai/settings 的 providers。测试连接会由服务端向 Provider 发起一次只读连通性探测。</div>
                    </div>
                    <Btn size="sm" icon={<RefreshCw size={13} />} loading={settingsQuery.isFetching} onClick={() => { void settingsQuery.refetch(); }}>刷新</Btn>
                  </div>
                  {providers.length === 0 ? (
                    <div className="empty-inline">尚未配置任何 Provider。在左侧填写并保存第一个 Provider，保存后刷新列表。</div>
                  ) : (
                    providers.map((p, i) => (
                      <div key={p.id || p.name || i} className="panel-card" style={{ boxShadow: 'none', marginBottom: 10, background: '#fbfcfe' }}>
                        <div className="row between wrap" style={{ gap: 6, marginBottom: 6 }}>
                          <div style={{ minWidth: 0 }}>
                            <b>{p.name || '未命名 Provider'}</b> {p.id === settings.active_provider_id ? <span className="tag blue" style={{ marginLeft: 4 }}>当前激活</span> : null}
                            <div className="cell-sub mono">{p.id || '无 id'}</div>
                          </div>
                          <div className="pill-row">
                            <Pill tone={p.enabled ? 'ok' : 'neutral'} dot>{p.enabled ? '已启用' : '未启用'}</Pill>
                            <span className={`tag ${p.egress_class === 'internal' ? 'green' : 'amber'}`}>{p.egress_class || 'external'}</span>
                            {p.supports_tools ? <span className="tag">支持工具</span> : <span className="tag">无工具</span>}
                            <span className="tag">{p.has_api_key ? '已配置密钥' : '未配置密钥'}</span>
                          </div>
                        </div>
                        <dl className="kv" style={{ gridTemplateColumns: '74px 1fr', fontSize: 12 }}>
                          <dt>模型</dt><dd className="mono breakable">{p.model || '—'}</dd>
                          <dt>Base URL</dt><dd className="mono breakable small">{p.base_url || '—'}</dd>
                        </dl>
                        <div className="row mt8">
                          {canManage ? (
                            <>
                              <Btn size="sm" icon={<Pencil size={13} />} onClick={() => editProvider(p)}>编辑</Btn>
                              <Btn size="sm" icon={<Activity size={13} />} loading={testingId === (p.id || '')} disabled={!p.id || testingId !== null} title={!p.id ? '缺少 Provider id，无法测试' : 'POST /ai/providers/{id}/test'} onClick={() => { void testProvider(p); }}>测试连接</Btn>
                            </>
                          ) : <span className="small muted">只读：缺少 ai.manage 权限</span>}
                        </div>
                      </div>
                    ))
                  )}
                  <div className="form-note">接口返回的 enabled、active_provider_id 与全局外发开关以服务端为准；页面不会自行推断已开启外部出网。</div>
                </div>
              </div>

              <div className="panel-card">
                <div className="row between wrap" style={{ marginBottom: 8 }}>
                  <div>
                    <h3 style={{ margin: 0 }}>模型与安全评测</h3>
                    <div className="form-note">GET /ai/evals 查看历史评测；POST /ai/evals/run 触发一次离线 golden set 评测，用于验证只读边界、引用与拒答行为。评测会消耗模型额度。</div>
                  </div>
                  <div className="row">
                    <Btn size="sm" icon={<RefreshCw size={13} />} loading={evalsQuery.isFetching} onClick={() => { void evalsQuery.refetch(); }}>刷新</Btn>
                    {canManage ? <Btn size="sm" variant="primary" icon={<Activity size={13} />} onClick={() => { setEvalError(null); setEvalOpen(true); }}>运行评测</Btn> : null}
                  </div>
                </div>
                {evalsQuery.error ? (
                  <ErrorState error={evalsQuery.error} onRetry={() => { void evalsQuery.refetch(); }} compact />
                ) : evalsQuery.isLoading ? (
                  <Skeleton variant="table" lines={3} />
                ) : evals.length === 0 ? (
                  <div className="empty-inline">还没有评测记录。{canManage ? '点击「运行评测」触发首次评测；结果会显示在这里。' : '管理员运行评测后可在此查看结果。'}</div>
                ) : (
                  <div className="table-wrap inside">
                    <table className="table" style={{ minWidth: 720 }}>
                      <thead><tr><th>评测</th><th>状态</th><th>得分</th><th>通过 / 总数</th><th>时间</th></tr></thead>
                      <tbody>
                        {evals.map((ev, i) => {
                          const rec = ev as unknown as Record<string, unknown>;
                          const name = typeof rec.name === 'string' ? rec.name : typeof rec.id === 'string' ? rec.id : `评测 ${i + 1}`;
                          const status = typeof rec.status === 'string' ? rec.status : '';
                          const score = typeof rec.score === 'number' ? rec.score : null;
                          const passed = typeof rec.passed === 'number' ? rec.passed : typeof rec.passed_count === 'number' ? rec.passed_count : null;
                          const total = typeof rec.total === 'number' ? rec.total : typeof rec.total_count === 'number' ? rec.total_count : typeof rec.cases === 'number' ? rec.cases : null;
                          const stTone = ['succeeded', 'success', 'passed', 'ok', 'completed'].includes(status.toLowerCase()) ? 'ok' : ['failed', 'error'].includes(status.toLowerCase()) ? 'crit' : status ? 'info' : 'neutral';
                          return (
                            <tr key={String(ev.id ?? i)}>
                              <td><div className="strong">{name}</div><div className="cell-sub mono">{typeof ev.id === 'string' ? ev.id : ''}</div></td>
                              <td><Pill tone={stTone} dot>{status || '未知'}</Pill></td>
                              <td className="mono">{score === null ? '—' : `${(score <= 1 ? score * 100 : score).toFixed(1)}${score <= 1 ? '%' : ''}`}</td>
                              <td className="mono">{passed === null && total === null ? '—' : `${passed ?? '—'} / ${total ?? '—'}`}</td>
                              <td className="small nowrap"><div>开始 {fmtDateTime(typeof rec.created_at === 'string' ? rec.created_at : typeof rec.started_at === 'string' ? rec.started_at : null)}</div><div className="cell-sub">结束 {fmtDateTime(typeof rec.finished_at === 'string' ? rec.finished_at : null)}</div></td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          ) : null}

          <div className="footnote">
            模型与评测为管理员能力（ai.manage）。Provider 的 Base URL、模型、API Key 与出网类别均由后端校验与加密保存；/ai/models 页面不提供任何写工具、绕过审计或修改主机配置的入口。
          </div>
        </div>
      ) : null}

      {tab === 'conversations' ? (
        <div className="stack-md">
          <div className="panel-card">
            <div className="row between wrap" style={{ marginBottom: 8 }}>
              <div>
                <h3 style={{ margin: 0 }}>我的会话</h3>
                <div className="form-note">GET /ai/conversations。会话仅对当前账号可见；删除会话会移除其消息记录与索引，不可恢复。</div>
              </div>
              <div className="row">
                <Btn size="sm" icon={<RefreshCw size={13} />} loading={conversationsQuery.isFetching} onClick={() => { void conversationsQuery.refetch(); }}>刷新</Btn>
                <Btn size="sm" variant="primary" icon={<Plus size={13} />} loading={convBusy} onClick={() => { setTab('chat'); setCurrentId(''); setInput(''); }}>新建对话</Btn>
              </div>
            </div>
            {conversationsQuery.error ? (
              <ErrorState error={conversationsQuery.error} onRetry={() => { void conversationsQuery.refetch(); }} />
            ) : conversationsQuery.isLoading ? (
              <Skeleton variant="table" lines={5} />
            ) : conversations.length === 0 ? (
              <EmptyState
                icon={<MessageSquare size={22} />}
                title="还没有会话"
                description="在「对话」中发送第一个问题后，会话会自动创建并保存在这里。所有会话仅当前账号可见，回答只基于你拥有权限的只读数据。"
                action={<Btn variant="primary" icon={<Plus size={15} />} onClick={() => { setTab('chat'); setCurrentId(''); }}>开始第一个对话</Btn>}
              />
            ) : (
              <div className="table-wrap inside">
                <table className="table" style={{ minWidth: 720 }}>
                  <thead><tr><th>会话</th><th>创建 / 更新</th><th>会话 ID</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
                  <tbody>
                    {conversations.map((c) => (
                      <tr key={c.id}>
                        <td>
                          <button type="button" className="link-btn" onClick={() => openConversation(c.id)} style={{ textAlign: 'left', font: 'inherit', fontWeight: 600 }}>
                            {c.title || '未命名会话'}
                          </button>
                          {currentId === c.id ? <span className="tag blue" style={{ marginLeft: 6 }}>当前</span> : null}
                        </td>
                        <td className="small nowrap"><div>创建 {fmtDateTime(c.created_at)}</div><div className="cell-sub">更新 {c.updated_at ? fmtRelative(c.updated_at) : '—'}</div></td>
                        <td><span className="mono small">{c.id}</span></td>
                        <td style={{ textAlign: 'right' }}>
                          <div className="table-actions" style={{ justifyContent: 'flex-end' }}>
                            <Btn size="sm" onClick={() => openConversation(c.id)}>打开</Btn>
                            <Btn size="sm" danger icon={<Trash2 size={13} />} onClick={() => { setDeleteError(null); setDeleteTarget(c); }}>删除</Btn>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
          <div className="footnote">会话记录用于保留上下文与引用；AI 的对话与工具调用元数据会写入 AI 交互审计，但 AI 输出本身不作为审计证据。删除会话不会删除已产生的审计日志。</div>
        </div>
      ) : null}

      {/* Delete conversation */}
      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => { if (!deleteBusy) setDeleteTarget(null); }}
        onConfirm={() => { void submitDelete(); }}
        title={`删除会话 · ${deleteTarget?.title || deleteTarget?.id || ''}`}
        description="删除后该会话的消息与上下文将被移除且不可恢复；已产生的审计记录与评测记录不受影响。"
        confirmLabel="删除会话"
        danger
        busy={deleteBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认删除该 AI 会话，并知悉无法恢复"
        error={deleteError}
      >
        <div className="confirm-facts"><span>会话 ID：<span className="mono">{deleteTarget?.id}</span></span><span>创建时间：{fmtDateTime(deleteTarget?.created_at)}</span></div>
      </ConfirmModal>

      {/* Create knowledge doc */}
      <Modal
        open={!!docModal}
        onClose={() => { if (!docBusy) setDocModal(null); }}
        title="新建知识库文档"
        subtitle="文档内容仅作为只读检索上下文，不会让 AI 获得任何执行能力"
        width="wide"
        closeDisabled={docBusy}
        footer={(
          <>
            <span className="left-note">文档入库后可供检索并作为回答引用来源</span>
            <Btn onClick={() => setDocModal(null)} disabled={docBusy}>取消</Btn>
            <Btn variant="primary" loading={docBusy} onClick={() => { void submitDoc(); }}>保存文档</Btn>
          </>
        )}
      >
        {docError ? <div className="warn-banner red" role="alert"><AlertTriangle size={15} /><div>{docError}</div></div> : null}
        {docModal ? (
          <>
            <Field label="标题" required htmlFor="kb-title">
              <input id="kb-title" className="input" value={docModal.title} onChange={(e) => setDocModal({ ...docModal, title: e.target.value })} placeholder="例如 Nginx 502 排障手册" disabled={docBusy} maxLength={200} />
            </Field>
            <Field label="正文内容" required htmlFor="kb-content" hint="支持纯文本 / Markdown 原文；请勿写入密码、Token 或私钥等敏感凭据（服务端仍会脱敏，但不应依赖）。">
              <textarea id="kb-content" className="input" rows={12} value={docModal.content} onChange={(e) => setDocModal({ ...docModal, content: e.target.value })} placeholder="写下排障步骤、判断依据与升级路径…" disabled={docBusy} />
            </Field>
          </>
        ) : null}
      </Modal>

      <ConfirmModal
        open={!!docDelete}
        onClose={() => { if (!docDeleteBusy) setDocDelete(null); }}
        onConfirm={() => { void submitDocDelete(); }}
        title={`删除知识文档 · ${docDelete?.title ?? ''}`}
        description="删除后该文档不再参与 Copilot 的知识检索与引用，历史回答中的已有引用仍保留文本。此操作不可撤销。"
        confirmLabel="删除文档"
        danger
        busy={docDeleteBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认删除该知识库文档"
        error={docDeleteError}
      >
        <div className="confirm-facts"><span>文档 ID：<span className="mono">{docDelete?.id}</span></span><span>标题：{docDelete?.title}</span></div>
      </ConfirmModal>

      <ConfirmModal
        open={evalOpen}
        onClose={() => { if (!evalBusy) setEvalOpen(false); }}
        onConfirm={() => { void submitEvalRun(); }}
        title="运行模型与安全评测"
        description="将由服务端使用当前激活的 Provider 对 golden set 执行一次评测，验证只读边界、引用与拒答行为。评测过程可能调用模型并消耗 token 额度；不会向任何主机执行动作。"
        confirmLabel="开始运行评测"
        busy={evalBusy}
        reasonRequired={false}
        ackRequired
        ackLabel="我确认运行评测，并知悉该操作会消耗模型额度且不会修改任何主机"
        error={evalError}
      >
        <div className="confirm-facts">
          <span>当前 Provider：{activeProvider ? `${activeProvider.name || '—'} · ${activeProvider.model || '—'}` : '未配置'}</span>
          <span>AI 可用性：{aiReady ? '已就绪' : aiNotReadyReason || '未知'}</span>
        </div>
      </ConfirmModal>
    </div>
  );
}
