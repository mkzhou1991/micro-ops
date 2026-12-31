// Host capability catalog (mirrors hostCapabilitySet in internal/api/hosts.go).

export interface CapabilityDef {
  name: string;
  label: string;
  description: string;
  /** Sensitive capabilities get an extra warning tone in the UI. */
  sensitive?: boolean;
}

export const HOST_CAPABILITIES: CapabilityDef[] = [
  { name: 'metrics.read', label: '指标采集', description: '允许 Agent 采集 CPU、内存、磁盘、网络等指标并上报。' },
  { name: 'logs.read', label: '日志读取', description: '允许从主机读取脱敏后的 systemd / 容器 / 系统日志。' },
  { name: 'service.read', label: '服务查看', description: '允许查看 systemd 服务列表与运行状态。' },
  { name: 'service.manage', label: '服务重启', description: '允许通过受控动作重启白名单内的 systemd 服务。', sensitive: true },
  { name: 'container.read', label: '容器查看', description: '允许查看容器列表与运行状态。' },
  { name: 'container.manage', label: '容器管理', description: '允许对容器执行受控的启停与重启操作。', sensitive: true },
  { name: 'disk.cleanup', label: '磁盘清理', description: '允许执行白名单内的磁盘清理动作（journald 轮转、包缓存清理）。', sensitive: true },
  { name: 'disk.analyze', label: '磁盘分析', description: '允许执行只读的磁盘占用分析。' },
  { name: 'terminal', label: 'Web SSH 终端', description: '允许有权限的用户通过受审计的 Web SSH 登录该主机；不做命令过滤，全部输入会被记录。', sensitive: true },
  { name: 'backup.source', label: '作为备份源', description: '允许将该主机纳入备份任务的数据源。' },
  { name: 'port.acl', label: '端口访问策略', description: '允许对该主机的端口应用访问策略（仅通过受控动作，只追加 drop 规则）。', sensitive: true },
  { name: 'security.baseline', label: '安全基线', description: '安全基线能力（M3 规划；当前版本不提供入口）。' },
];

export function capLabel(name: string): string {
  return HOST_CAPABILITIES.find((c) => c.name === name)?.label ?? name;
}

export function isCapOn(caps: Record<string, boolean> | undefined | null, name: string): boolean {
  return caps?.[name] === true;
}
