import type { JsonSchemaProperty, ParamSchema } from '../types';

export type ParamValues = Record<string, unknown>;

export function initialParamValues(schema: ParamSchema | null | undefined): ParamValues {
  const out: ParamValues = {};
  const props = schema?.properties ?? {};
  for (const [name, prop] of Object.entries(props)) {
    if (prop && prop.default !== undefined) out[name] = prop.default;
  }
  return out;
}

export function validateParams(schema: ParamSchema | null | undefined, values: ParamValues): Record<string, string> {
  const errors: Record<string, string> = {};
  const props = schema?.properties ?? {};
  const required = schema?.required ?? [];
  for (const name of required) {
    const v = values[name];
    if (v === undefined || v === null || (typeof v === 'string' && v.trim() === '')) {
      errors[name] = '此项为必填';
    }
  }
  for (const [name, prop] of Object.entries(props)) {
    const v = values[name];
    if (v === undefined || v === null || v === '') continue;
    if (prop.type === 'number' || prop.type === 'integer') {
      const n = typeof v === 'number' ? v : Number(v);
      if (!Number.isFinite(n)) {
        errors[name] = '请输入有效数字';
        continue;
      }
      if (prop.type === 'integer' && !Number.isInteger(n)) {
        errors[name] = '请输入整数';
        continue;
      }
      if (typeof prop.minimum === 'number' && n < prop.minimum) errors[name] = `不能小于 ${prop.minimum}`;
      if (typeof prop.maximum === 'number' && n > prop.maximum) errors[name] = `不能大于 ${prop.maximum}`;
    }
    if (prop.type === 'string' && typeof prop.pattern === 'string' && typeof v === 'string' && v !== '') {
      try {
        if (!new RegExp(prop.pattern).test(v)) errors[name] = '格式不符合要求';
      } catch {
        // ignore invalid server-side pattern
      }
    }
  }
  return errors;
}

/** Build the params payload, coercing numbers/booleans and dropping empty optional fields. */
export function buildParams(schema: ParamSchema | null | undefined, values: ParamValues): Record<string, unknown> {
  const props = schema?.properties ?? {};
  const required = new Set(schema?.required ?? []);
  const out: Record<string, unknown> = {};
  for (const [name, prop] of Object.entries(props)) {
    const v = values[name];
    if (v === undefined || v === null) {
      if (required.has(name)) out[name] = v;
      continue;
    }
    if (typeof v === 'string' && v.trim() === '') {
      if (required.has(name)) out[name] = '';
      continue;
    }
    if (prop.type === 'number' || prop.type === 'integer') {
      out[name] = typeof v === 'number' ? v : Number(v);
    } else if (prop.type === 'boolean') {
      out[name] = Boolean(v);
    } else if (typeof v === 'string') {
      out[name] = v.trim();
    } else {
      out[name] = v;
    }
  }
  return out;
}

function propLabel(name: string, prop: JsonSchemaProperty): string {
  return prop.title || name;
}

interface ParamsFormProps {
  schema: ParamSchema | null | undefined;
  values: ParamValues;
  errors?: Record<string, string>;
  onChange: (values: ParamValues) => void;
  disabled?: boolean;
  idPrefix?: string;
  emptyText?: string;
}

/** Renders a form directly from a runbook's JSON-schema-like params_schema. */
export default function ParamsForm({ schema, values, errors = {}, onChange, disabled = false, idPrefix = 'param', emptyText }: ParamsFormProps) {
  const props = schema?.properties ?? {};
  const names = Object.keys(props);
  const required = new Set(schema?.required ?? []);

  if (names.length === 0) {
    return <div className="empty-inline">{emptyText ?? '该剧本无需额外参数，可直接生成预览。'}</div>;
  }

  const setValue = (name: string, value: unknown) => onChange({ ...values, [name]: value });

  return (
    <div className="form-grid">
      {names.map((name) => {
        const prop = props[name] ?? {};
        const id = `${idPrefix}-${name}`;
        const label = propLabel(name, prop);
        const isRequired = required.has(name);
        const err = errors[name];
        const hint = (
          <>
            {prop.description || ''}
            {prop.type ? <span className="mono muted"> · {prop.type}{prop.enum ? ` (${prop.enum.join(' / ')})` : ''}</span> : null}
          </>
        );
        const shared = { id, disabled, 'aria-invalid': err ? true : undefined } as const;
        const wide = prop.type === 'string' && (prop.format === 'textarea' || ['command', 'script', 'note', 'notes', 'description'].includes(name));

        let control;
        if (Array.isArray(prop.enum) && prop.enum.length > 0) {
          control = (
            <select {...shared} className="input" value={values[name] === undefined || values[name] === null ? '' : String(values[name])} onChange={(e) => setValue(name, e.target.value)}>
              <option value="">{isRequired ? '请选择…' : '不指定'}</option>
              {prop.enum.map((opt) => <option key={String(opt)} value={String(opt)}>{String(opt)}</option>)}
            </select>
          );
        } else if (prop.type === 'boolean') {
          control = (
            <label className="check-line" style={{ cursor: 'pointer', paddingTop: 6 }}>
              <input {...shared} type="checkbox" checked={Boolean(values[name])} onChange={(e) => setValue(name, e.target.checked)} />
              <span>{prop.description || '启用'}</span>
            </label>
          );
        } else if (prop.type === 'number' || prop.type === 'integer') {
          control = (
            <input
              {...shared}
              className="input"
              type="number"
              step={prop.type === 'integer' ? 1 : 'any'}
              min={typeof prop.minimum === 'number' ? prop.minimum : undefined}
              max={typeof prop.maximum === 'number' ? prop.maximum : undefined}
              value={values[name] === undefined || values[name] === null ? '' : String(values[name])}
              onChange={(e) => setValue(name, e.target.value === '' ? '' : Number(e.target.value))}
              placeholder={prop.default !== undefined ? String(prop.default) : undefined}
            />
          );
        } else if (wide) {
          control = (
            <textarea
              {...shared}
              className="input mono"
              rows={3}
              value={values[name] === undefined || values[name] === null ? '' : String(values[name])}
              onChange={(e) => setValue(name, e.target.value)}
              placeholder={prop.default !== undefined ? String(prop.default) : ''}
            />
          );
        } else {
          control = (
            <input
              {...shared}
              className="input"
              type={prop.format === 'password' ? 'password' : 'text'}
              value={values[name] === undefined || values[name] === null ? '' : String(values[name])}
              onChange={(e) => setValue(name, e.target.value)}
              placeholder={prop.default !== undefined ? String(prop.default) : ''}
              autoComplete="off"
            />
          );
        }

        return (
          <div className={`field ${wide ? 'full' : ''}`} key={name}>
            <label htmlFor={id}>
              {label}{isRequired ? <span className="req"> *</span> : null}
              <span className="mono muted small" style={{ fontWeight: 400, marginLeft: 6 }}>{name}</span>
            </label>
            {control}
            {hint && (prop.description || prop.type) && prop.type !== 'boolean' ? <div className="form-note">{hint}</div> : null}
            {err ? <div className="field-error">{err}</div> : null}
          </div>
        );
      })}
    </div>
  );
}
