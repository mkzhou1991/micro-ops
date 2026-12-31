// Central API client: fetch wrapper, CSRF handling, unified ApiError and SSE.
import type { ActionPreview, ExecuteActionResponse } from '../types';

export const API_BASE = '/api/v1';

/** CSRF token lives in module memory only (never localStorage). Restored via GET /me. */
let csrfToken = '';

export function setCsrfToken(token?: string | null): void {
  csrfToken = token ?? '';
}

export function getCsrfToken(): string {
  return csrfToken;
}

export class ApiError extends Error {
  status: number;
  code: string;
  requestId?: string;
  details?: unknown;

  constructor(status: number, code: string, message: string, requestId?: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = details;
  }
}

export function isApiError(err: unknown): err is ApiError {
  return err instanceof ApiError;
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    const suffix = err.requestId ? `（请求 ID: ${err.requestId}）` : '';
    return `${err.message || err.code}${suffix}`;
  }
  if (err instanceof Error) return err.message;
  return '未知错误';
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError';
}

type QueryValue = string | number | boolean | null | undefined;

export function buildQuery(params: Record<string, QueryValue>): string {
  const search = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    search.set(k, String(v));
  }
  const s = search.toString();
  return s ? `?${s}` : '';
}

export const UNAUTHORIZED_EVENT = 'microops:unauthorized';

const PUBLIC_AUTH_PREFIXES = ['/setup/', '/auth/', '/pki/'];

function isPublicAuthPath(path: string): boolean {
  return PUBLIC_AUTH_PREFIXES.some((p) => path.startsWith(p));
}

async function parseError(res: Response, path: string, silent401 = false): Promise<ApiError> {
  let code = `http_${res.status}`;
  let message = res.statusText || `请求失败（HTTP ${res.status}）`;
  let requestId: string | undefined = res.headers.get('X-Request-ID') || undefined;
  let details: unknown;
  try {
    const text = await res.text();
    if (text) {
      const body: unknown = JSON.parse(text);
      if (body && typeof body === 'object') {
        const rec = body as Record<string, unknown>;
        const errObj = (rec.error ?? rec) as Record<string, unknown>;
        if (typeof errObj.code === 'string') code = errObj.code;
        if (typeof errObj.message === 'string' && errObj.message) message = errObj.message;
        if (typeof errObj.request_id === 'string' && errObj.request_id) requestId = errObj.request_id;
        details = errObj.details;
        if (!errObj.message && typeof rec.message === 'string') message = rec.message;
      }
    }
  } catch {
    // keep status-derived defaults when body is not JSON
  }
  if (res.status === 401 && !silent401 && !isPublicAuthPath(path)) {
    window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
  }
  return new ApiError(res.status, code, message, requestId, details);
}

export interface RequestOptions {
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  /** Do not broadcast the global 401 event (used by session bootstrap probes). */
  silent401?: boolean;
}

export async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = (opts.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = { Accept: 'application/json', ...(opts.headers ?? {}) };
  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }
  let body: BodyInit | undefined;
  if (opts.body !== undefined && method !== 'GET' && method !== 'HEAD') {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body,
      credentials: 'include',
      signal: opts.signal,
      cache: 'no-store',
    });
  } catch (err) {
    if (isAbortError(err)) throw err;
    throw new ApiError(0, 'network_error', '无法连接 MicroOps 服务，请检查网络或服务状态');
  }
  if (!res.ok) {
    throw await parseError(res, path, opts.silent401);
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  if (!text) return undefined as T;
  const contentType = res.headers.get('Content-Type') ?? '';
  if (contentType.includes('json')) {
    return JSON.parse(text) as T;
  }
  // tolerate JSON responses without a JSON content-type
  try {
    return JSON.parse(text) as T;
  } catch {
    return text as unknown as T;
  }
}

export function uuid(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `idem-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}

/** Download a protected binary/text resource (e.g. audit CSV export). */
export async function requestBlob(path: string): Promise<Blob> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      headers: { Accept: '*/*' },
      credentials: 'include',
      cache: 'no-store',
    });
  } catch (err) {
    if (isAbortError(err)) throw err;
    throw new ApiError(0, 'network_error', '无法连接 MicroOps 服务，请检查网络或服务状态');
  }
  if (!res.ok) throw await parseError(res, path);
  return res.blob();
}

export const api = {
  get<T>(path: string, opts?: Omit<RequestOptions, 'method' | 'body'>): Promise<T> {
    return request<T>(path, { ...opts, method: 'GET' });
  },
  post<T>(path: string, body?: unknown, opts?: Omit<RequestOptions, 'method' | 'body'>): Promise<T> {
    return request<T>(path, { ...opts, method: 'POST', body });
  },
  put<T>(path: string, body?: unknown, opts?: Omit<RequestOptions, 'method' | 'body'>): Promise<T> {
    return request<T>(path, { ...opts, method: 'PUT', body });
  },
  patch<T>(path: string, body?: unknown, opts?: Omit<RequestOptions, 'method' | 'body'>): Promise<T> {
    return request<T>(path, { ...opts, method: 'PATCH', body });
  },
  del<T>(path: string, body?: unknown, opts?: Omit<RequestOptions, 'method' | 'body'>): Promise<T> {
    return request<T>(path, { ...opts, method: 'DELETE', body });
  },
};

// ---------- Actions (preview -> confirm -> job) ----------

export interface PreviewActionBody {
  action_type: string;
  targets: string[];
  params: Record<string, unknown>;
  reason: string;
  [k: string]: unknown;
}

export interface ExecuteActionBody {
  preview_id: string;
  confirmed: true;
  reason: string;
}

export function unwrapPreview(raw: ActionPreview | { preview: ActionPreview }): ActionPreview {
  if (raw && typeof raw === 'object' && 'preview' in raw && raw.preview && typeof raw.preview === 'object') {
    const inner = raw.preview as ActionPreview;
    if (!inner.preview_id && 'preview_id' in raw) {
      return { ...inner, preview_id: (raw as ActionPreview).preview_id };
    }
    return inner;
  }
  return raw as ActionPreview;
}

export async function previewAction(body: PreviewActionBody): Promise<ActionPreview> {
  const raw = await api.post<ActionPreview | { preview: ActionPreview }>('/actions/preview', body);
  return unwrapPreview(raw);
}

export async function executeAction(body: ExecuteActionBody & Record<string, unknown> = { preview_id: '', confirmed: true, reason: '' }): Promise<ExecuteActionResponse> {
  const { preview_id, confirmed, reason, ...rest } = body;
  const payload: ExecuteActionBody & Record<string, unknown> = { preview_id, confirmed, reason, ...rest };
  return api.post<ExecuteActionResponse>('/actions', payload, {
    headers: { 'Idempotency-Key': uuid() },
  });
}

// ---------- SSE (POST + streaming) ----------

export interface SseEvent {
  event: string;
  data: string;
}

export interface SseHandlers {
  signal?: AbortSignal;
  onEvent: (ev: SseEvent) => void;
}

/** POST an SSE request and dispatch parsed events. Throws ApiError for non-2xx responses. */
export async function postSse(path: string, body: unknown, handlers: SseHandlers): Promise<void> {
  const headers: Record<string, string> = {
    Accept: 'text/event-stream',
    'Content-Type': 'application/json',
  };
  if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      credentials: 'include',
      signal: handlers.signal,
      cache: 'no-store',
    });
  } catch (err) {
    if (isAbortError(err)) throw err;
    throw new ApiError(0, 'network_error', '无法连接 MicroOps 服务，请检查网络或服务状态');
  }
  if (!res.ok) throw await parseError(res, path);
  if (!res.body) throw new ApiError(0, 'stream_unavailable', '当前浏览器不支持流式响应');

  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  const flushFrame = (frame: string) => {
    let event = 'message';
    const dataLines: string[] = [];
    for (const rawLine of frame.split(/\r?\n/)) {
      if (!rawLine || rawLine.startsWith(':')) continue;
      const colon = rawLine.indexOf(':');
      const field = colon === -1 ? rawLine : rawLine.slice(0, colon);
      let value = colon === -1 ? '' : rawLine.slice(colon + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (field === 'event') event = value || 'message';
      else if (field === 'data') dataLines.push(value);
    }
    if (dataLines.length === 0 && event === 'message') return;
    handlers.onEvent({ event, data: dataLines.join('\n') });
  };

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let match: RegExpExecArray | null;
      const sep = /\r?\n\r?\n/g;
      let lastIndex = 0;
      while ((match = sep.exec(buffer)) !== null) {
        const frame = buffer.slice(lastIndex, match.index);
        lastIndex = match.index + match[0].length;
        if (frame.trim()) flushFrame(frame);
      }
      buffer = buffer.slice(lastIndex);
    }
    buffer += decoder.decode();
    if (buffer.trim()) flushFrame(buffer);
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore lock release errors on aborted streams
    }
  }
}

export function errStatus(err: unknown): number {
  return err instanceof ApiError ? err.status : 0;
}

export function errCode(err: unknown): string {
  return err instanceof ApiError ? err.code : '';
}
