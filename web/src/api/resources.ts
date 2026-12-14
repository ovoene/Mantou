import api, { type RequestOpts, UPLOAD_TIMEOUT_MS } from './client'

// 通用资源 CRUD 客户端，对应后端 /api/<name> 的 list/create/update/delete。
// create 的返回可能携带后端透传的非致命告警（如 DDNS 首次同步失败提示），供前端 toast。
export interface ResourceCreateResult<T> {
  item: T
  warning?: string
}

export function resourceApi<T extends { id?: string }>(name: string) {
  const base = `/${name}`
  return {
    list: (opts?: RequestOpts) => api.get<T[]>(base, undefined, opts),
    create: (item: Partial<T>) => api.post<ResourceCreateResult<T>>(base, item),
    update: (id: string, item: Partial<T>) => api.put<T>(`${base}/${id}`, item),
    remove: (id: string) => api.del<{ ok: boolean }>(`${base}/${id}`),
    // 列表里那个启用开关专用：只发 enabled，后端在已存的那份配置上改这一项。
    // 只有后端声明了 setEnabled 的资源才有这个端点（消息路由接收器 / 通知目标、网络唤醒），
    // 其余资源调用会 404 —— 页面上没有内联开关，也就不会调到。
    toggle: (id: string, enabled: boolean) =>
      api.post<{ id: string; enabled: boolean }>(`${base}/${id}/toggle`, { enabled }),
  }
}

// 数据目录里一条没人引用的文件（或暂存目录）。kind / note 是键名，界面上另行翻译。
export interface StorageItem {
  path: string
  kind: 'upload' | 'cert' | 'restore' | 'temp'
  size: number
  modTime: number
  isDir?: boolean
  note?: string
}

// 入站防护（面板自身）的一条自动封禁记录。时间为 Unix 秒。
// rounds 是该地址累计被封的次数，用来在界面上区分"偶发误伤"与"一直在敲门的那个"。
export interface FirewallBan {
  ip: string
  bannedAt: number
  until: number
  rounds: number
  // 以下四项只有服务防护的封禁带（面板入站防护的封禁没有）：
  // reason 行为信号（目前只有 tls-handshake），trigger 越过的是哪个窗口（burst / window），
  // triggerSeconds / triggerLimit 是触发那一刻该窗口的时长与阈值。
  reason?: string
  trigger?: string
  triggerSeconds?: number
  triggerLimit?: number
}

// 服务防护（连接层）的配置。
//
// 后端**不再**下发拼好的状态摘要：那句话原先是硬编码中文，英文界面上会突然冒出一行中文，
// 而且它与模块页的表单是两份来源、可以各说各话。业务页的只读状态条改成拿下面这几个
// 结构化字段自己按 i18n 拼（见 GfwStatusChip.vue），于是两处显示天然同源。
export interface GfwConfig {
  enabled: boolean
  level: string
  allowIps: string[]
  denyIps: string[]
  // 表格用的整行（地址 + 备注 + 加入时间 + 来源）。allowIps / denyIps 仍在：业务页状态条只要条数。
  allowEntries?: GfwListEntry[]
  denyEntries?: GfwListEntry[]
  autoBan: boolean
  windowSeconds: number
  windowLimit: number
  burstSeconds: number
  burstLimit: number
  banMinutes: number
  memoryMB: number
}

// GfwPreset 一个检测档位对应的具体数值，由后端下发整张表。
//
// 前端**不抄**这几组数字：抄一份就意味着两边可以各改各的，而且没人会发现——
// 换档位时界面显示的与服务端实际会执行的可以完全不同。换档位即取这张表里的对应行。
export interface GfwPreset {
  level: string
  windowSeconds: number
  windowLimit: number
  burstSeconds: number
  burstLimit: number
  banMinutes: number
}

// GET /global-firewall 的完整返回。业务页只取 config，模块页取全量（含 limits 渲染表单）。
export interface GfwResp {
  config: GfwConfig
  bans: { items: FirewallBan[]; total: number; limit: number; now?: number }
  memory: { usedBytes: number; limitMB: number }
  limits: {
    maxIps: number
    // 名单添加对话框的两道上限：一次最多贴多少条、备注最多几个字。
    maxBatch: number
    maxNoteRunes: number
    maxMemoryMB: number
    maxBanMinutes: number
    minWindowSeconds: number
    maxWindowSeconds: number
    minLimit: number
    maxLimit: number
    // levels 含 custom（"不套预设、数值手填"），顺序即界面上的排列顺序。
    levels: string[]
    presets: GfwPreset[]
  }
}

// PUT /global-firewall 的提交体。数值字段可选：后端按"缺省即沿用当前值"合并，
// 因此首次保存带全量即可，后续只调某一两项也不会把其余项冲掉。
export interface GfwUpdateReq {
  enabled?: boolean
  level?: string
  allowIps?: string[]
  denyIps?: string[]
  autoBan?: boolean
  windowSeconds?: number
  windowLimit?: number
  burstSeconds?: number
  burstLimit?: number
  banMinutes?: number
  memoryMB?: number
}

// POST /global-firewall/bans/deny 的返回：把封禁来源升级成拒绝名单的结果。
//
// added/skipped 分开报是有用的：批量升级时「20 条里有 18 条早就在名单里」与「新增了 20 条」
// 对用户是完全不同的两件事。capped 表示名单已满（maxIps 条）、后面的目标没能加进去——
// 这一条必须让界面显式提示，悄悄丢掉后半截会让人以为所有来源都已封死。
// denyIps 是服务端规范化之后的整份名单，前端据此直接刷新黑名单页，不必自己猜结果。
export interface GfwDenyResp {
  ok: boolean
  added: number
  skipped: number
  capped: boolean
  maxIps: number
  // 顺带解除的临时封禁条数：加入拒绝名单后那条封禁已无意义（判定顺序里拒绝名单在前）。
  unbanned: number
  denyIps: string[]
  denyEntries?: GfwListEntry[]
}

// 服务防护名单里的一行。addedAt 为 0 表示不详（这一列上线之前就在名单里的条目）；
// source 为 autoban 表示是从「自动封禁」一键升级进来的，legacy 表示升级到新格式之前就已在名单里
// （加入时间是升级那一刻补的），空串为手工添加。
export interface GfwListEntry {
  ip: string
  note: string
  addedAt: number
  source: string
}

export type GfwListName = 'allow' | 'deny'

// 一次添加的分拣结果，每个地址只会落进其中一类。dryRun 时 added 是"将新增"。
export interface GfwAddPlan {
  added: string[]
  existing: string[]
  duplicate: string[]
  invalid: string[]
  capped: string[]
}

export interface GfwListAddResp {
  ok: boolean
  list: GfwListName
  dryRun: boolean
  maxIps: number
  plan: GfwAddPlan
  entries: GfwListEntry[]
}

// DNS 服务商元信息（供前端动态渲染凭证表单）。
export interface ProviderField {
  key: string
  required: boolean
  secret: boolean
}
export interface ProviderInfo {
  name: string
  fields: ProviderField[]
}

// 更新检测结果。
export interface UpdateCheck {
  currentVersion: string
  latestVersion: string
  hasUpdate: boolean
  configured: boolean
  networkError: boolean
  // 是否因 GitHub API 限额（未认证 60 次/小时/IP）被拒；与 networkError 区分：限流是"请求太频繁"，不是断网。
  rateLimited?: boolean
  // 限流时可重试的剩余秒数（来自 GitHub X-RateLimit-Reset）；可能缺失。
  retryAfterSec?: number
	checked: boolean
	releaseUrl: string
	// 编译时间，来自后端 version 接口的 buildTime；空字符串表示未知。
	buildTime?: string
	// 官网地址，来自后端 version 接口的 officialUrl。
	officialUrl?: string
	// 程序说明：从在线清单（ManifestURL）的 description 字段拉取，关于页只读展示。
	description?: string
}

// 上传更新包前的密码验证结果（见后端 api_update_auth.go）。
export interface SelfUpdateAuth {
  // 这份一次性授权还剩几秒可用；紧接着的那一次上传会用掉它。
  expiresIn: number
}

// Web 服务子项访问（连接）日志一条。
export interface WebAccessLog {
  time: number
  childId: string
  service: string
  method: string
  host: string
  status: number
  ms: number
  remote: string
  // 事件类型：connect=连接 / disconnect=断开 / error=错误 / denied=被 IP 规则拒绝。
  event: string
  // 错误 / 拒绝的具体原因（上游 err 或 IP 规则动作描述）；连接 / 断开时为空。
  reason?: string
}

// 网络唤醒候选网卡（后端 wol.InterfaceInfo）。
// auto 标记「自动」模式实际会用到的网卡：虚拟网卡（容器网桥/虚拟机/隧道）与公网网卡
// 都被排除——往它们广播既唤不醒设备，又会把目标 MAC 送给容器对端或同机房邻居。
// 一条登录会话（「登录设备」列表的一行，见后端 sessionInfo）。时间均为 Unix 秒。
export interface LoginSession {
  id: string
  current: boolean
  createdAt: number
  lastActiveAt: number
  lastSeenAt: number
  expiresAt: number
  loginIp: string
  lastIp: string
  userAgent: string
  closing: boolean
}

export interface WOLInterface {
  name: string
  ip: string
  broadcast: string
  virtual: boolean
  public: boolean
  auto: boolean
}

// 各功能资源。
export const credentialsApi = resourceApi('credentials')
export const ddnsApi = resourceApi('ddns')
export const webServicesApi = resourceApi('webservices')
export const forwardsApi = resourceApi('forwards')
export const wolApi = resourceApi('wol')
export const cronApi = resourceApi('crontasks')
export const certsApi = resourceApi('certs')
export const acmeAccountsApi = resourceApi('acme-accounts')

// 资源动作。
export const actions = {
  wake: (id: string) => api.post<{ ok: boolean; result: string }>(`/wol/${id}/wake`),
  runDdns: (id: string) => api.post<{ ok: boolean; result: string }>(`/ddns/${id}/run`),
  runCron: (id: string) => api.post<{ ok: boolean; result: string }>(`/crontasks/${id}/run`),
  cronDescribe: (expr: string, lang?: string) =>
    api.get<{ text: string }>(`/meta/cron-describe`, { expr, lang }),
  // 批量翻译：一次往返问完整张列表的描述（后端按重复的 expr= 读取，items 与传入顺序一致）。
  // 手工拼查询串而不是把数组交给 axios 序列化——axios 默认会拼成 `expr[]=A&expr[]=B`，
  // 而后端读的是重复的 `expr=`（Gin 的 c.QueryArray("expr")），带方括号就一条都取不到。
  cronDescribeBatch: (exprs: string[], lang?: string) => {
    const qs = new URLSearchParams()
    for (const e of exprs) qs.append('expr', e)
    if (lang) qs.append('lang', lang)
    return api.get<{ text: string; items: string[] }>(`/meta/cron-describe?${qs.toString()}`)
  },
  issueCert: (id: string) => api.post<{ ok: boolean; result: string }>(`/certs/${id}/issue`),
  // 只导出证书（不含私钥），凭会话即可。
  exportCert: (id: string) => api.get<{ certPem: string; keyPem?: string }>(`/certs/${id}/export`),
  // 连私钥一起导出：后端要当场验一次当前账户与密码（见 handleExportCertWithKey）。
  // 走 POST 是为了让凭据留在请求体里，不进地址栏、浏览器历史与访问日志。
  exportCertWithKey: (id: string, account: string, password: string) =>
    api.post<{ certPem: string; keyPem?: string }>(`/certs/${id}/export`, { account, password }),
  importCert: (payload: { id: string; certPem: string; keyPem: string }) =>
    api.post<{ ok: boolean }>(`/certs/import`, payload),
  // 启用/禁用证书（列表快捷操作）；禁用被面板 HTTPS 引用的证书时后端返回 409。
  toggleCert: (id: string, enabled: boolean) =>
    api.post<{ id: string; enabled: boolean }>(`/certs/${id}/toggle`, { enabled }),
  providers: () => api.get<{ dns: ProviderInfo[] }>(`/meta/providers`),
  // 网络唤醒候选网卡。挂在 /meta 下而非 /wol/interfaces：后者与 /wol/:id 在后端路由树同层冲突。
  wolInterfaces: () => api.get<WOLInterface[]>(`/meta/wol-interfaces`),
  // 让后端马上探一轮在线状态（打开唤醒页时调一次）。只投递信号，结果随列表下一次刷新带回。
  wolProbe: () => api.post<{ ok: boolean }>(`/meta/wol-probe`, undefined, { silent: true }),
  // 检查更新。force=true 时附加 ?force=1 跳过后端 30 分钟缓存，
  // 用于「检查更新」按钮：确保断网/限流等瞬态不可达状态不被缓存挡住，点按钮立即重连检测。
  updateCheck: (force?: boolean) =>
    api.get<UpdateCheck>(`/meta/update-check${force ? '?force=1' : ''}`),
  // 上传更新包前验一次当前密码；通过后这条会话拿到一份一次性授权，供紧接着的那一次上传用。
  selfUpdateAuth: (account: string, password: string) =>
    api.post<SelfUpdateAuth>(`/meta/self-update/auth`, { account, password }),
  // 保存引入新静态根目录的 Web 服务之前验一次密码（见后端 static_root_auth.go），
  // 换来的一次性授权由紧接着的那一次保存用掉；返回形状与上传更新包前那次相同。
  staticRootAuth: (account: string, password: string) =>
    api.post<SelfUpdateAuth>(`/meta/static-root/auth`, { account, password }),
  // 上传 tar.gz 更新包执行自更新（非 Windows 生效）。
  selfUpdate: (form: FormData) =>
    api.raw.post(`/meta/self-update`, form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: UPLOAD_TIMEOUT_MS,
    }),
  // 登录设备：仍有效的会话列表（当前会话排第一），以及踢下线 / 注销其他所有设备。
  listSessions: () => api.get<{ sessions: LoginSession[]; now: number }>(`/auth/sessions`),
  revokeSession: (id: string) => api.post<{ ok: boolean }>(`/auth/sessions/revoke`, { id }),
  revokeOtherSessions: () => api.post<{ ok: boolean; revoked: number }>(`/auth/sessions/revoke-others`),
  // 修改账户：可选改用户名 + 改密码（改密码需验旧密码）。
  changeAccount: (payload: { username?: string; oldPassword: string; newPassword?: string }) =>
    api.post<{ ok: boolean; usernameChanged: boolean; passwordChanged: boolean }>(`/auth/account`, payload),
  // Web 服务运行态：各子项活跃连接数（childId -> 数量）。
  // 周期轮询类请求传 { silent: true }，后端不据此救活待删除会话。
  webStats: (opts?: RequestOpts) => api.get<Record<string, number>>(`/web/stats`, undefined, opts),
  // Web 服务各子项链接状态（childId -> {lastOK, lastErr, lastStatus}）。
  webChildStatus: (opts?: RequestOpts) =>
    api.get<Record<string, { lastOK: number; lastErr: number; lastStatus: number }>>(`/web/child-status`, undefined, opts),
  // Web 服务子项访问（连接）日志。
  webChildLogs: (child: string, limit?: number) =>
    api.get<WebAccessLog[]>(`/web/child-logs`, { child, limit }),
  // 列表内联开关：专用轻量端点，**不写"配置已保存"审计日志**（用户硬性要求）。
  // 与 toggleCert 同思路；编辑弹窗底部「保存」按钮走完整 PUT 路径产生审计日志。
  toggleWebService: (id: string, enabled: boolean) =>
    api.post<{ id: string; enabled: boolean }>(`/webservices/${id}/toggle`, { enabled }),
  toggleWebServiceChild: (pid: string, cid: string, enabled: boolean) =>
    api.post<{ id: string; child: string; enabled: boolean }>(`/webservices/${pid}/children/${cid}/toggle`, { enabled }),
  // 列表子项删除：专用轻量端点，审计用"删除"动词（非"保存"）。
  deleteWebServiceChild: (pid: string, cid: string) =>
    api.del<{ ok: boolean }>(`/webservices/${pid}/children/${cid}`),
  // 日志文件信息：当前路径、文件个数、合计大小（MB）。
  logInfo: () => api.get<{ path: string; count: number; sizeMB: number }>(`/settings/logs/info`),
  // 手动清空所有日志：删除日志文件及其历史备份后自动创建空日志文件，并清空内存环形缓冲。
  clearLogs: () => api.post<{ ok: boolean }>(`/settings/logs/clear`),
  // 数据目录里没人再引用的文件：换掉的背景图、删掉证书后剩下的文件、导入中断留下的暂存目录。
  storageInfo: () =>
    api.get<{ items: StorageItem[]; count: number; totalSize: number; truncated: boolean; limit: number }>(
      `/settings/storage`,
    ),
  // 按列表清理。服务端会重新扫一遍、只删这次也扫得出来的那些，对不上号的记进 skipped。
  cleanupStorage: (paths: string[]) =>
    api.post<{ ok: boolean; removed: number; skipped: number; freed: number; failed: string[] }>(
      `/settings/storage/cleanup`,
      { paths },
    ),
  // 立即重启整个程序（换掉进程，不是面板内部重启）。
  // 响应先回、进程后换，因此这个请求会正常返回，随后连接才断开。
  restartNow: () => api.post<{ ok: boolean; restarting: boolean }>(`/settings/restart-now`),
  // 入站防护当前仍在生效的自动封禁。只读内存（封禁不落盘），total 是实际总数，
  // items 最多 limit 条——攻击规模上去之后不会把整张表都发给设置页。
  firewallBans: () =>
    api.get<{ items: FirewallBan[]; total: number; limit: number }>(`/settings/firewall/bans`),
  // 解除封禁：带 ip 解除单个，不带则全部解除。
  clearFirewallBans: (ip?: string) =>
    api.post<{ ok: boolean; cleared: number }>(`/settings/firewall/bans/clear`, ip ? { ip } : {}),
  // 服务防护（连接层）：配置 + 封禁名单 + 额度上限。
  // 业务页（Web 服务 / 消息路由）只读取 config 里的结构化字段，自己按 i18n 拼状态文本。
  //
  // 接口路径与这几个方法名仍带 globalFirewall / global-firewall：那是这个模块改名前的旧名
  // （曾叫「全局防火墙」）。界面文案已全部改成「服务防护」，但路径属于对外契约、
  // 标识符又牵连后端包名与配置键，一并改名收益只是好看，风险却是加一次配置迁移，
  // 所以刻意只改文案。见到两套叫法不必怀疑是漏改。
  globalFirewall: () => api.get<GfwResp>(`/global-firewall`),
  // 保存服务防护配置。带全量字段即为整份覆盖；后端再按加载期规则规范化、校验后落盘。
  updateGlobalFirewall: (payload: GfwUpdateReq) =>
    api.put<GfwConfig>(`/global-firewall`, payload),
  // 当前生效的自动封禁（只读内存，不落盘）。
  // now 是服务端当前时间（Unix 秒），用来校正「剩余」一列与浏览器时钟的偏差。
  globalFirewallBans: () =>
    api.get<{ items: FirewallBan[]; total: number; limit: number; now?: number }>(`/global-firewall/bans`),
  // 解除服务防护的封禁：带 ip 解除单个，不带则全部解除。
  clearGlobalFirewallBans: (ip?: string) =>
    api.post<{ ok: boolean; cleared: number }>(`/global-firewall/bans/clear`, ip ? { ip } : {}),
  // 把封禁来源升级成拒绝名单（永久、落盘）：带 ip 升级单个，all=true 升级当前全部生效封禁。
  //
  // 不用「读一份 denyIps、前端追加、再整体 PUT」是刻意的：PUT 的名单语义是整体替换，
  // 而前端手里那份是打开页面那一刻取的，期间别处新增的条目会被静默抹掉。
  // 这条口子的读—改—写在服务端配置写锁内完成，并在同一次请求里解除对应的临时封禁。
  denyGlobalFirewallBans: (target: { ip?: string; all?: boolean }) =>
    api.post<GfwDenyResp>(`/global-firewall/bans/deny`, target),
  // 往白名单 / 黑名单批量添加。dryRun=true 只分拣不落盘，供添加对话框做实时预览——
  // 预览与真添加在服务端走同一个分拣函数，因此"预览说加 3 条"与实际结果不会对不上。
  addGlobalFirewallList: (req: {
    list: GfwListName
    items: { ip: string; note?: string }[]
    dryRun?: boolean
  }) => api.post<GfwListAddResp>(`/global-firewall/lists/add`, req),
  // 从白名单 / 黑名单删除：带 ips 删这几条，all=true 清空整张名单。
  removeGlobalFirewallList: (req: { list: GfwListName; ips?: string[]; all?: boolean }) =>
    api.post<{ ok: boolean; list: GfwListName; removed: number; entries: GfwListEntry[] }>(
      `/global-firewall/lists/remove`,
      req,
    ),
}
