import type { ReactNode } from 'react';
import { ShieldCheck, Sparkles, Waypoints } from 'lucide-react';

export function BrandMark() {
  return (
    <div className="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="3" y="4" width="18" height="6" rx="2" />
        <rect x="3" y="14" width="18" height="6" rx="2" />
        <path d="M7 7h.01M7 17h.01M12 7h5M12 17h5" />
      </svg>
    </div>
  );
}

export function AuthShell({ children, cardWide = false }: { children: ReactNode; cardWide?: boolean }) {
  return (
    <div className="auth-shell">
      <section className="auth-brand" aria-label="MicroOps 介绍">
        <div className="brand">
          <BrandMark />
          <div>
            <div className="brand-name">MicroOps 微管</div>
            <div className="brand-sub">服务器微管理平台</div>
          </div>
        </div>
        <h2 className="auth-title">把服务器运维的<br /><span>每一次变更</span>都变得可预览、可追溯。</h2>
        <p className="auth-desc">
          面向 Linux 主机群的轻量运维控制台：资产与接入、指标告警、网络与端口、受控动作与任务队列、备份演练、审计链路，以及只读 AI 运维助手。
        </p>
        <div className="auth-points">
          <div className="auth-point">
            <span className="ap-ic"><ShieldCheck size={16} /></span>
            <div><b>默认安全</b>Cookie 会话 + 强制 TOTP 二次验证 + CSRF 防护；每次写操作都要说明原因并写入审计。</div>
          </div>
          <div className="auth-point">
            <span className="ap-ic"><Waypoints size={16} /></span>
            <div><b>受控动作链路</b>所有变更遵循「参数校验 → 预览 → 人工确认 → 任务 → 逐主机结果 → 审计」，不提供任意 shell 入口。</div>
          </div>
          <div className="auth-point">
            <span className="ap-ic"><Sparkles size={16} /></span>
            <div><b>只读 AI 辅助</b>Copilot 只调用只读工具并标注引用来源，不会代替你执行动作。</div>
          </div>
        </div>
        <div className="auth-brand-foot">
          MicroOps · 真实控制面登录入口<br />
          系统状态与登录事件会被记录到审计链路。
        </div>
      </section>
      <section className="auth-panel">
        <div className={`auth-card ${cardWide ? 'wide' : ''}`}>{children}</div>
      </section>
    </div>
  );
}
