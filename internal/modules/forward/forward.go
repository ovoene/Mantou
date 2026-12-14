package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"mantou/internal/config"
	"mantou/internal/ipx"
	"mantou/internal/logx"
	"mantou/internal/module"
	"mantou/internal/netguard"
)

// 极简端口转发：一条规则 = 监听端口 → 目标地址:端口（TCP/UDP，支持 IPv6↔IPv4）。
// 不再暴露连接数/超时等细项，改用下列内置默认值。
const (
	// tcpKeepAlivePeriod TCP 连接的 keepalive 探测周期，是空闲/半开连接的回收机制（见 pipe）。
	tcpKeepAlivePeriod = 30 * time.Second
	udpIdleTimeout     = 60 * time.Second // UDP 会话空闲超时
	dialTimeout        = 10 * time.Second // 连接后端超时
	// maxConnsPerRunner 单个监听端口允许的最大并发 TCP 连接数 / UDP 活跃会话数，
	// 防止单条规则被海量连接拖垮内存与文件描述符；达到上限后新连接被直接拒绝。
	maxConnsPerRunner = 1024
	// maxConnsPerSource 同一来源 IP 在单条规则上最多占用的并发 TCP 连接 / UDP 会话数（审计 N-03）。
	//
	// 只有每端口上限时，一个匿名来源开满 1024 条空闲连接（对端协议栈会自动应答 keepalive）
	// 就能长期独占这条规则，其他所有人都连不进来。按来源再分一层，让单个来源最多占八分之一；
	// 128 对一个办公室的 NAT 出口也绰绰有余。
	maxConnsPerSource = 128
	// udpResolveTTL UDP 目标地址解析结果的缓存时长（审计 N-03）。
	// 新会话建立在单协程的收包循环里，目标填域名时每建一条会话都解析一次 DNS，
	// 慢解析会把整条收包循环卡住；缓存之后最多每 30 秒解析一次。
	udpResolveTTL = 30 * time.Second
	// maxConnsTotal 本模块**所有规则合计**的活跃连接上限（TCP 连接 + UDP 会话同池）。
	//
	// 光有 maxConnsPerRunner 是不够的：它守的是"每个监听端口"，而一条规则可以写
	// 20000-21000 这样的端口范围、展开出 1000 个 runner，那句保护于是被端口数乘掉
	// （1024 × 1000 ≈ 一百万条）。这个数字把乘法变回加法。
	//
	// 取值按文件描述符与缓冲预算定：一条 TCP 连接占 2 个 fd（客户端侧 + 后端侧），
	// 4096 条即 8192 个，现代系统装得下（Go 1.19 起运行时会把 RLIMIT_NOFILE 的
	// 软上限抬到硬上限）；没有 splice 的平台上每条连接每方向一块 32 KiB 缓冲，
	// 全部同时在拷贝的极端情况是 4096 × 64 KiB = 256 MiB，仍然是可预算的数。
	// 参照：面板自己的两个监听各 512 条（见 webservice / webhook 的 maxConns）。
	maxConnsTotal = 4096
	// copyBufSize 回退拷贝路径的缓冲大小（走 splice 的平台不会用到，见 copyBufPool）。
	copyBufSize = 32 * 1024
	// udpDatagramMax 单个 UDP 数据报的理论上限，读缓冲不能小于它，否则超长数据报会被截断。
	udpDatagramMax = 64 * 1024
	// acceptRetryMin / acceptRetryMax 是 Accept 遇到"过一会儿就好"的错误时的退避区间
	// （见 acceptTCP）。指数退避，从 5ms 翻到 1s 为止——足够熬过一阵文件描述符紧张，
	// 又不至于在真的恢复之后还傻等。
	acceptRetryMin = 5 * time.Millisecond
	acceptRetryMax = time.Second
)

// ConfigWriter 供模块回写规则运行态（LastError）。
// Snapshot 返回只读共享快照（不可修改），用于每次连接失败都要执行的"错误是否变化"比对；
// UpdateState 只更新内存并合并落盘到 state.json，不会重写 config.json（见 config/state.go）。
type ConfigWriter interface {
	UpdateState(mutate func(c *config.Config)) error
	Snapshot() *config.Config
}

// Module 管理所有端口转发规则的生命周期。
// 每条启用的规则会启动对应的 TCP/UDP 监听器；配置变更时按 ID 差量重建。
type Module struct {
	mu      sync.Mutex
	log     *logx.Logger
	cfgMgr  ConfigWriter
	runners map[string]*runner // key = rule.ID
	// panelPort 面板自己的管理端口，每次 Reload 刷新，供 TCP 拨号闸读取（见 runner.dialControl）。
	panelPort atomic.Int64
	// conns 所有规则共用的活跃连接总闸（见 maxConnsTotal）。
	// 挂在 Module 而不是包级变量：包级的那份会被同一个进程里的多个 Module 共用，
	// 测试之间互相污染，而这里恰恰要测"名额有没有还回来"。
	conns connGate
}

// connGate 活跃连接总数闸。
//
// 写法与 runner.activeConns 保持一致（先加、超了再退回去），不换成 CAS 循环：
// 这个"先加再判"版本从不让超过上限的连接继续往下走，只是计数会短暂虚高，
// 而两处相邻的代码用同一个惯用法比省掉那点虚高更要紧。
type connGate struct {
	cur atomic.Int64
}

// enter 占一个名额，占不到返回 false。
func (g *connGate) enter() bool {
	if g.cur.Add(1) > maxConnsTotal {
		g.cur.Add(-1)
		return false
	}
	return true
}

// leave 归还名额。
func (g *connGate) leave() { g.cur.Add(-1) }

// New 创建端口转发模块。
func New(log *logx.Logger, cfgMgr ConfigWriter) *Module {
	return &Module{
		log:     log,
		cfgMgr:  cfgMgr,
		runners: make(map[string]*runner),
	}
}

// Name 实现 module.Module。
func (m *Module) Name() string { return "forward" }

// Reload 依据配置差量启停转发规则。
// 单条规则可声明端口范围（ListenPort..ListenPortEnd）：内部展开为若干单端口 runner，
// 键为 "ruleID#listenPort"，目标端口按相同偏移从 TargetPort 递增，或（SameTargetPort）全部共用 TargetPort。
// 各端口的启动错误按父规则 ID 聚合后回写到规则 LastError。
func (m *Module) Reload(cfg *config.Config) error {
	m.mu.Lock()
	m.panelPort.Store(int64(cfg.Panel.Port))

	// 启动错误按父规则聚合，最后回写到规则 LastError。
	// 在展开之前就声明：监听端口或目标撞上面板端口的运行项在展开阶段就被剔掉，那也是要让用户看见的错误。
	errsByRule := make(map[string][]string)

	// 展开期望运行项。
	desired := make(map[string]expandedRule)
	for _, r := range cfg.Forwards {
		if !r.Enabled {
			continue
		}
		for _, er := range expandRule(r) {
			// 运行期防御一：监听端口不得撞上**面板管理端口**（审计 L-01）。
			//
			// 面板监听 0.0.0.0（Panel.Listen 固定值），而 ReloadAll 在面板 Start 之前跑，
			// 先绑端口的是这里。撞上的后果分平台，两边都很难自查：
			// Linux 上面板 bind 失败、进程直接退出（面板自锁，只能手改 config.json）；
			// Windows 上两者共存，回环仍回面板但所有非回环网卡落到转发上，远程管理入口静默消失。
			//
			// 保存接口已经拦过一道（internal/server 的 validateForward / forwardListensOnPanel），
			// 这里拦的是没走过保存校验的那三条路：整份导入、版本迁移、手改 config.json。
			// 这一道尤其要紧——它是「已经存进去的坏配置」唯一的解药：面板照常起得来，
			// 用户能进界面把规则改掉。
			if cfg.Panel.Port > 0 && er.rule.ListenPort == cfg.Panel.Port {
				m.log.Warn("端口转发的监听端口与面板管理端口冲突，已跳过该端口",
					"rule", er.rule.Name, "listen", er.rule.ListenPort, "panelPort", cfg.Panel.Port)
				errsByRule[er.parentID] = append(errsByRule[er.parentID],
					fmt.Sprintf("端口 %d：与面板管理端口冲突，已跳过", er.rule.ListenPort))
				continue
			}
			// 运行期防御二：目标不得是**本机的面板端口**。
			//
			// 保存接口已经拦过一道（internal/server 的 validateForward / forwardTargetsPanel，
			// 那里也写着完整理由），这里是第二道——配置还能经整份导入、版本迁移、手改
			// config.json 三条路进来，而那三条都不走保存校验。与 webservice 模块对
			// 「服务端口撞面板端口」的处理同一形状：跳过该项 + 告警，不让整次 Reload 失败。
			//
			// 为什么必须有这一道：一条 `8443 → 127.0.0.1:面板端口` 的规则会让面板收到的
			// 每个连接对端都变成本机地址，于是入站防护的来源判定（仅局域网 / 拒绝名单 /
			// 自动封禁）、登录限流的分桶与审计日志里的来源**同时**失效。
			if er.rule.TargetPort == cfg.Panel.Port && ipx.IsLocalHost(er.rule.TargetHost) {
				m.log.Warn("端口转发目标指向本机面板端口，已跳过该端口",
					"rule", er.rule.Name, "listen", er.rule.ListenPort,
					"target", er.rule.TargetHost, "targetPort", er.rule.TargetPort)
				errsByRule[er.parentID] = append(errsByRule[er.parentID],
					fmt.Sprintf("端口 %d：目标 %s:%d 指向本机面板端口，已跳过",
						er.rule.ListenPort, er.rule.TargetHost, er.rule.TargetPort))
				continue
			}
			desired[er.key] = er
		}
	}

	// 停止已删除 / 已禁用 / 范围收缩掉的运行项。
	// 仅在锁内把 runner 从 map 摘除，真正的 stop()（含 wg.Wait，繁忙连接需等到连接自身结束）
	// 放到解锁后进行，避免持锁长时间等待阻塞 Status/其他 Reload。
	var toStop []*runner
	for key, run := range m.runners {
		if _, ok := desired[key]; !ok {
			toStop = append(toStop, run)
			delete(m.runners, key)
		}
	}

	// 启动或重建规则，按父规则聚合启动错误（errsByRule 在展开之前就已声明）。
	for key, er := range desired {
		existing, ok := m.runners[key]
		if ok && existing.signature == ruleSignature(er.rule) {
			continue // 未变化
		}
		if ok {
			// 重建：同样先摘除，stop 延后到解锁后，避免持锁等待。
			delete(m.runners, key)
			toStop = append(toStop, existing)
		}
		run := newRunner(er.rule, m.log, &m.conns)
		run.panelPort = &m.panelPort
		if err := run.start(); err != nil {
			m.log.Error("端口转发启动失败", "rule", er.rule.Name, "listen", er.rule.ListenPort, "err", err.Error())
			errsByRule[er.parentID] = append(errsByRule[er.parentID], fmt.Sprintf("端口 %d：%s", er.rule.ListenPort, err.Error()))
			continue
		}
		m.runners[key] = run
	}

	// 回写每条规则的运行态错误：
	//   启用中 —— 写本轮聚合到的启动错误（无错则清空）；
	//   已禁用 —— 一律清空。否则禁用一条曾报错的规则后它已不再运行，列表却仍挂着
	//   一条永不更新的旧错误（状态列红点 +「上次错误」标签）。setLastError 取值不变即不落盘，
	//   所以对早已为空的禁用项这趟是免费的。
	for i := range cfg.Forwards {
		r := &cfg.Forwards[i]
		if !r.Enabled {
			m.setLastError(r.ID, "")
			continue
		}
		msg := ""
		if errs := errsByRule[r.ID]; len(errs) > 0 {
			msg = strings.Join(errs, "; ")
		}
		m.setLastError(r.ID, msg)
	}

	m.mu.Unlock()
	// 锁外停止旧运行项，避免长阻塞持锁。
	for _, run := range toStop {
		run.stop()
	}
	return nil
}

// expandedRule 是端口范围展开后的单端口运行项。
type expandedRule struct {
	key      string // "ruleID#listenPort"
	parentID string // 所属规则 ID
	rule     config.ForwardRule
}

// maxRangePorts 单条规则允许展开的最大端口数，防止误配置导致海量监听。
// 单一取值放在 config，保存接口的范围校验（validateForward）与这里的展开兜底共用它。
const maxRangePorts = config.MaxForwardRangePorts

// expandRule 把一条规则展开为若干单端口运行项。
// ListenPortEnd<=ListenPort 视为单端口。目标端口按 SameTargetPort 决定映射：
// false（默认）时按 (listen-起点) 偏移从 TargetPort 递增；true 时所有监听端口共用同一个 TargetPort。
// 超出 65535 的监听/目标端口会被跳过。
func expandRule(r config.ForwardRule) []expandedRule {
	start := r.ListenPort
	end := r.ListenPortEnd
	if end <= start {
		end = start
	}
	if end-start+1 > maxRangePorts {
		end = start + maxRangePorts - 1
	}
	out := make([]expandedRule, 0, end-start+1)
	for p := start; p <= end; p++ {
		if p < 1 || p > 65535 {
			continue
		}
		// 多对一：所有监听端口都落到同一个 TargetPort，不加偏移。
		tp := r.TargetPort
		if !r.SameTargetPort {
			tp = r.TargetPort + (p - start)
		}
		if tp < 1 || tp > 65535 {
			continue
		}
		sr := r
		sr.ListenPort = p
		sr.ListenPortEnd = 0
		sr.TargetPort = tp
		out = append(out, expandedRule{
			key:      fmt.Sprintf("%s#%d", r.ID, p),
			parentID: r.ID,
			rule:     sr,
		})
	}
	return out
}

// setLastError 仅在取值变化时回写，避免无谓的磁盘写入。
func (m *Module) setLastError(ruleID, msg string) {
	if m.cfgMgr == nil {
		return
	}
	// 用只读快照比对：每条连接失败都会走到这里（例如后端宕机时的连接风暴），
	// 为读一个字符串深拷贝整份配置纯属浪费。仅在取值确有变化时才走 Update 落盘。
	msg = config.TruncateStatus(msg)
	cur := ""
	for _, r := range m.cfgMgr.Snapshot().Forwards {
		if r.ID == ruleID {
			cur = r.LastError
			break
		}
	}
	if cur == msg {
		return
	}
	_ = m.cfgMgr.UpdateState(func(c *config.Config) {
		for i := range c.Forwards {
			if c.Forwards[i].ID == ruleID {
				c.Forwards[i].LastError = msg
				return
			}
		}
	})
}

// Close 停止所有转发。
func (m *Module) Close() error {
	m.mu.Lock()
	var toStop []*runner
	for id, run := range m.runners {
		toStop = append(toStop, run)
		delete(m.runners, id)
	}
	m.mu.Unlock()
	// 锁外停止，避免持锁等待 wg.Wait。
	for _, run := range toStop {
		run.stop()
	}
	return nil
}

// Status 实现 module.StatusReporter。
func (m *Module) Status() module.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	active := 0
	healthy := true
	for _, run := range m.runners {
		if run.healthy() {
			active++
		} else {
			healthy = false
		}
	}
	return module.Status{
		Name:    "forward",
		Total:   len(m.runners),
		Active:  active,
		Healthy: healthy,
	}
}

// ruleSignature 生成规则关键字段的指纹，用于判断是否需要重建。
// 包含 Bind（监听绑定地址）：改绑地址（如 0.0.0.0 → 127.0.0.1）需能热重载。
func ruleSignature(r config.ForwardRule) string {
	return fmt.Sprintf("%s|%s|:%d/%s|%s:%d", r.Protocol, strings.TrimSpace(r.Bind), r.ListenPort, r.Family, r.TargetHost, r.TargetPort)
}

// runner 承载单条规则的运行态。
type runner struct {
	rule      config.ForwardRule
	signature string
	log       *logx.Logger
	// conns 模块级的连接总闸，所有 runner 共用一个（见 maxConnsTotal）。
	conns *connGate
	// panelPort 指向 Module.panelPort；nil（单测里直接 newRunner）表示不做面板端口拨号检查。
	panelPort *atomic.Int64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	tcpLn   net.Listener
	udpConn *net.UDPConn
	// udpIdle UDP 会话的空闲超时，取 udpIdleTimeout；做成字段只为让测试能把它调短。
	udpIdle time.Duration

	failed         atomic.Bool
	activeConns    atomic.Int64 // 当前活跃 TCP 连接数，用于并发上限判定
	firstTCPLogged atomic.Bool  // 是否已记录首条 TCP 连接（用于日志降级）
	firstUDPLogged atomic.Bool  // 是否已记录首条 UDP 会话（用于日志降级）
	capWarned      atomic.Bool  // 是否已就并发达上限告警过一次（避免刷屏）
	totalWarned    atomic.Bool  // 是否已就模块级连接总数达上限告警过一次
	acceptWarned   atomic.Bool  // 是否已就 Accept 暂时失败（退避重试）告警过一次
	sourceWarned   atomic.Bool  // 是否已就单一来源达上限告警过一次

	// dialWarn 拨号失败的 WARN 限频（见 logDialFailed）。
	dialWarn logThrottle

	// perSource 每个来源 IP 当前占用的连接/会话数（见 maxConnsPerSource）。
	perSource sourceCounter

	// udpTargetMu / udpTarget / udpTargetAt 缓存 UDP 目标地址的解析结果（见 udpResolveTTL）。
	udpTargetMu sync.Mutex
	udpTarget   *net.UDPAddr
	udpTargetAt time.Time
}

// sourceCounter 按来源 IP 计数。零值可用。
type sourceCounter struct {
	mu sync.Mutex
	m  map[string]int
}

// inc 计数加一并返回加后的值。
func (c *sourceCounter) inc(ip string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = make(map[string]int)
	}
	c.m[ip]++
	return c.m[ip]
}

// dec 计数减一，归零即删键。
func (c *sourceCounter) dec(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := c.m[ip] - 1; n > 0 {
		c.m[ip] = n
	} else {
		delete(c.m, ip)
	}
}

// sourceIP 取地址里的主机部分作为来源键：IPv4 是地址本身，IPv6 归到所在的 /64。
//
// 不能按单个 IPv6 地址计：一个 IPv6 用户手里通常就是一整个 /64，换一个后缀就是一个
// 全新的"来源"，maxConnsPerSource 这道闸对他等于不存在——单个用户照样能把本端口与
// 全模块的连接名额占满。口径与 Web 服务的限流、封禁一致（ipx.BucketString）。
func sourceIP(addr string) string {
	host := ipx.RemoteHost(addr)
	if ip := net.ParseIP(host); ip != nil {
		return ipx.BucketString(ip)
	}
	return host
}

// dialWarnEvery 同一条规则两条"转发连接失败" WARN 之间至少隔多久。
const dialWarnEvery = 5 * time.Minute

// logThrottle 按时间间隔放行 WARN，并数出期间被压下了多少条。零值可用。
type logThrottle struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

// allow 返回这一条能否以 WARN 记录；能的话一并返回上次 WARN 之后被压下的条数。
func (l *logThrottle) allow(now time.Time, every time.Duration) (ok bool, suppressed int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < every {
		l.suppressed++
		return false, 0
	}
	l.last = now
	suppressed, l.suppressed = l.suppressed, 0
	return true, suppressed
}

// logDialFailed 记一次"转发连接失败"：每条规则每 dialWarnEvery 最多一条 WARN（带上期间被压下的次数），
// 其余降为 DEBUG。
//
// 这条日志是匿名可触发的：后端一旦连不上，外面每连进来一次就是一条。日志默认只留 1000 条、
// 轮转不留备份，于是约一千次连接就能把登录失败等审计记录整个冲掉（实测 123 次连接
// 写出 123 条 WARN）。本文件其它会被外部连接触发的日志都是"首条 WARN、其后 DEBUG"，
// 这里没有照搬"其后永远 DEBUG"：后端恢复之后再次宕机，管理员仍该在日志里看到。
func (r *runner) logDialFailed(proto, remote string, err error) {
	if ok, suppressed := r.dialWarn.allow(time.Now(), dialWarnEvery); ok {
		r.log.Warn("转发连接失败", "rule", r.rule.Name, "remote", remote, "target", r.targetAddr(),
			"proto", proto, "err", err.Error(), "suppressed", suppressed)
		return
	}
	r.log.Debug("转发连接失败", "rule", r.rule.Name, "remote", remote, "target", r.targetAddr(),
		"proto", proto, "err", err.Error())
}

// logSourceCapReached 单一来源达上限：首次 WARN，其后 DEBUG。
func (r *runner) logSourceCapReached(proto, remote string) {
	if r.sourceWarned.CompareAndSwap(false, true) {
		r.log.Warn("同一来源的转发并发已达上限，暂时拒绝该来源的新连接", "rule", r.rule.Name,
			"remote", remote, "proto", proto, "limit", maxConnsPerSource)
		return
	}
	r.log.Debug("同一来源的转发并发已达上限", "rule", r.rule.Name, "remote", remote, "proto", proto)
}

// resolveUDPTarget 返回 UDP 目标地址，解析结果缓存 udpResolveTTL。
// 解析失败而手上有旧结果时继续用旧的：DNS 一时抖动不该让新会话全部建不起来。
func (r *runner) resolveUDPTarget() (*net.UDPAddr, error) {
	r.udpTargetMu.Lock()
	defer r.udpTargetMu.Unlock()
	if r.udpTarget != nil && time.Since(r.udpTargetAt) < udpResolveTTL {
		return r.udpTarget, nil
	}
	ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", r.rule.TargetHost)
	if err != nil || len(ips) == 0 {
		if r.udpTarget != nil {
			return r.udpTarget, nil
		}
		if err == nil {
			err = fmt.Errorf("目标 %s 没有解析出地址", r.rule.TargetHost)
		}
		return nil, err
	}
	target := &net.UDPAddr{IP: net.IP(ips[0].Unmap().AsSlice()), Port: r.rule.TargetPort}
	// 与 TCP 的 dialControl 同一道链路本地拦截（审计 S-03），看的是**解析之后**的地址：
	// 目标写成域名、再解析到 169.254.169.254 也躲不过去。
	if netguard.IsLinkLocal(target.IP) {
		return nil, fmt.Errorf("%w：转发目标 %s 解析到 %s", netguard.ErrLinkLocalBlocked, r.rule.TargetHost, target.IP)
	}
	r.udpTarget = target
	r.udpTargetAt = time.Now()
	return r.udpTarget, nil
}

// ErrPanelPortTarget 转发目标在拨号时解析到了本机的面板管理端口。
var ErrPanelPortTarget = errors.New("已拦截指向本机面板管理端口的转发连接")

// dialControl 是 TCP 拨号闸：目标**解析后**落在本机地址的面板端口上就拒绝连接。
//
// Reload 与保存接口里那两道检查只认得字面上的 IP 和 localhost；目标填一个解析到本机的
// 域名（127.0.0.1.nip.io、本机的 DDNS 域名、hosts 里的别名）就从旁边绕过去了。
// 而绕过的后果与那两道要挡的完全一样：面板收到的每个连接对端都是本机地址，入站防护
// （仅局域网 / 拒绝名单 / 自动封禁）、登录限流的分桶和审计日志里的来源同时失效。
// 所以最后一道放在连接真正建立的那一刻，看的是 DNS 解析之后的 IP——与 Web 服务的
// dialGuard 同一个做法。UDP 不需要：面板只走 TCP。
func (r *runner) dialControl(network, address string, c syscall.RawConn) error {
	// 链路本地无条件拦（审计 S-03）：一条"本机端口 → 169.254.169.254:80"的转发规则，
	// 等于把云主机的元数据接口（上面挂着实例的临时凭证）原样发布到公网；
	// 目标写成一个解析到那里的域名也一样，所以看的是解析之后的地址。
	// 口径与 Web 服务反代、netguard 共享出站一致：只拦链路本地，内网目标照常放行。
	if err := netguard.BlockLinkLocal(network, address, c); err != nil {
		return err
	}
	if r.panelPort == nil {
		return nil
	}
	panel := int(r.panelPort.Load())
	if panel <= 0 {
		return nil
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	if port, err := strconv.Atoi(portStr); err != nil || port != panel {
		return nil
	}
	if !ipx.IsLocalHost(host) {
		return nil
	}
	return fmt.Errorf("%w：目标 %s 解析到 %s（面板端口 %d）", ErrPanelPortTarget, r.rule.TargetHost, address, panel)
}

func newRunner(rule config.ForwardRule, log *logx.Logger, conns *connGate) *runner {
	ctx, cancel := context.WithCancel(context.Background())
	return &runner{
		rule:      rule,
		signature: ruleSignature(rule),
		log:       log,
		conns:     conns,
		ctx:       ctx,
		cancel:    cancel,
		udpIdle:   udpIdleTimeout,
	}
}

func (r *runner) healthy() bool { return !r.failed.Load() }

// logConnEstablished 记录一条「转发连接建立」：每种协议仅首条以 INFO 记录，其余降级为 DEBUG。
// 参考 Web 服务日志「首次记录、后续抑制」的策略，避免高频短连接把日志刷满。
func (r *runner) logConnEstablished(proto, remote string, first *atomic.Bool) {
	if first.CompareAndSwap(false, true) {
		r.log.Info("转发连接建立", "rule", r.rule.Name, "remote", remote, "target", r.targetAddr(), "proto", proto)
	} else {
		r.log.Debug("转发连接建立", "rule", r.rule.Name, "remote", remote, "target", r.targetAddr(), "proto", proto)
	}
}

// logCapReached 在并发达上限而拒绝新连接时记录：首次以 WARN 提示瓶颈，其后降级为 DEBUG。
func (r *runner) logCapReached(proto, remote string) {
	if r.capWarned.CompareAndSwap(false, true) {
		r.log.Warn("转发并发连接已达上限，暂时拒绝新连接", "rule", r.rule.Name, "remote", remote, "proto", proto, "limit", maxConnsPerRunner)
	} else {
		r.log.Debug("转发并发连接已达上限，拒绝新连接", "rule", r.rule.Name, "remote", remote, "proto", proto, "limit", maxConnsPerRunner)
	}
}

// logTotalCapReached 在模块级连接总数达上限而拒绝新连接时记录。
//
// 与 logCapReached 分成两条而不是共用一条：这两种"满了"的下一步动作完全不同——
// 单端口满了通常是那条规则自己的流量问题，而总数满了意味着全部规则加起来触到了
// 进程预算，要看的是别的规则。日志里不写清楚，排查会从错的地方开始。
func (r *runner) logTotalCapReached(proto, remote string) {
	if r.totalWarned.CompareAndSwap(false, true) {
		r.log.Warn("转发连接总数已达上限，暂时拒绝新连接", "rule", r.rule.Name, "remote", remote, "proto", proto, "limit", maxConnsTotal)
	} else {
		r.log.Debug("转发连接总数已达上限，拒绝新连接", "rule", r.rule.Name, "remote", remote, "proto", proto, "limit", maxConnsTotal)
	}
}

// listenAddr 返回监听地址。bind 留空则监听所有本机地址（0.0.0.0/::，具体地址族由网络类型决定）；
// 填具体 IP（如 127.0.0.1）则仅该网卡可访问——避免把内部转发无差别暴露在 0.0.0.0 上。
func (r *runner) listenAddr() string {
	bind := strings.TrimSpace(r.rule.Bind)
	return net.JoinHostPort(bind, fmt.Sprintf("%d", r.rule.ListenPort))
}

// targetAddr 目标地址；拨号时用基础网络（tcp/udp）自动选择 v4/v6，天然支持 IPv6↔IPv4。
func (r *runner) targetAddr() string {
	return net.JoinHostPort(r.rule.TargetHost, fmt.Sprintf("%d", r.rule.TargetPort))
}

// start 依据协议启动监听。任一子协议启动失败时回滚已启动的监听，避免（如 both 模式下
// TCP 已起、UDP 失败）监听器与 accept 协程泄漏——调用方 Reload 在出错时直接丢弃 runner。
func (r *runner) start() error {
	proto := r.rule.Protocol
	if proto == "tcp" || proto == "both" || proto == "" {
		if err := r.startTCP(); err != nil {
			r.stop() // 回滚（此时尚无已启动项，安全幂等）
			return err
		}
	}
	if proto == "udp" || proto == "both" {
		if err := r.startUDP(); err != nil {
			r.stop() // 回滚：关闭可能已启动的 TCP 监听与其 accept 协程
			return err
		}
	}
	r.log.Info("端口转发已启动", "rule", r.rule.Name, "listen", r.listenAddr(),
		"target", r.targetAddr(), "proto", proto)
	return nil
}

func (r *runner) stop() {
	r.cancel()
	if r.tcpLn != nil {
		_ = r.tcpLn.Close()
	}
	if r.udpConn != nil {
		_ = r.udpConn.Close()
	}
	r.wg.Wait()
}

// ---------- TCP ----------

func (r *runner) startTCP() error {
	ln, err := net.Listen(tcpNetwork(r.rule.Family), r.listenAddr())
	if err != nil {
		r.failed.Store(true)
		return fmt.Errorf("TCP 监听失败: %w", err)
	}
	r.tcpLn = ln
	r.wg.Add(1)
	go r.acceptTCP(ln)
	return nil
}

// acceptTCP 接受连接直到监听被关闭。
//
// 两类失败必须分开对待，这也是这里不是一句 return 了事的原因：
//
//   - 文件描述符耗尽（EMFILE / ENFILE）是"过一会儿就好"的：全进程一时间开的连接太多，
//     或者宿主机的 ulimit 偏低。就地退出会让这个端口从此再不接客，而进程还活着、
//     别的规则还在正常转发，用户完全看不出这一条已经死了。所以退避重试。
//
//   - 其余错误（含监听器被外力关掉）意味着这个监听已经废了。此时**必须**点上 failed：
//     Status() 数的是 m.runners 的条数，一个早已不再 accept 的 runner 若不点这个标记，
//     总览页照旧把它算成"活跃且健康"——那是用户唯一能看到的信号，绿着就等于没人知道。
func (r *runner) acceptTCP(ln net.Listener) {
	defer r.wg.Done()
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-r.ctx.Done():
				return // stop() 关的监听，正常收摊
			default:
			}
			if isTempAcceptErr(err) {
				delay = nextAcceptDelay(delay)
				r.logAcceptRetry(err, delay)
				select {
				case <-time.After(delay):
					continue
				case <-r.ctx.Done():
					return
				}
			}
			r.failed.Store(true)
			r.log.Warn("TCP accept 失败，该端口已停止接收连接", "rule", r.rule.Name,
				"listen", r.listenAddr(), "err", err.Error())
			return
		}
		delay = 0 // 接住一条就说明缓过来了，下次再遇到从最小退避重新开始
		// 单一来源的上限最先判（审计 N-03）：被它挡下的连接不该先去占用另外两道闸的名额。
		src := sourceIP(conn.RemoteAddr().String())
		if r.perSource.inc(src) > maxConnsPerSource {
			r.perSource.dec(src)
			_ = conn.Close()
			r.logSourceCapReached("tcp", conn.RemoteAddr().String())
			continue
		}
		// 并发上限：超过则立即关闭本次连接并跳过，避免连接无限堆积。
		// 两道闸：本端口的（maxConnsPerRunner）与全部规则合计的（maxConnsTotal）。
		// 先判本端口的——它是本地计数，且"某条规则自己太忙"是更常见的情形。
		if r.activeConns.Add(1) > maxConnsPerRunner {
			r.activeConns.Add(-1)
			r.perSource.dec(src)
			_ = conn.Close()
			r.logCapReached("tcp", conn.RemoteAddr().String())
			continue
		}
		if !r.conns.enter() {
			r.activeConns.Add(-1) // 上一道闸已经加过了，这里要一并退回去
			r.perSource.dec(src)
			_ = conn.Close()
			r.logTotalCapReached("tcp", conn.RemoteAddr().String())
			continue
		}
		r.wg.Add(1)
		go r.handleTCP(conn, src)
	}
}

// isTempAcceptErr 判断一个 Accept 错误值不值得退避重试。
//
// 只认"资源一时不够"这一类：EMFILE（本进程 fd 用满）、ENFILE（系统 fd 用满）。
// 这两个常量在 Linux 与 Windows 的 syscall 包里都有定义，所以不必按平台分文件；
// Windows 上真正的句柄耗尽报的是 WSAEMFILE，落不进这里，于是退化成"标记 failed 后退出"，
// 与其它未知错误同路——宁可报不健康，也不要悄悄地不再接客。
//
// 刻意不用 net.Error.Temporary()：它已被废弃，且语义含糊到标准库自己都在改口。
func isTempAcceptErr(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}

// nextAcceptDelay 按上一次的退避时长算下一次：0 → 最小值，其后翻倍并封顶。
func nextAcceptDelay(prev time.Duration) time.Duration {
	if prev <= 0 {
		return acceptRetryMin
	}
	if next := prev * 2; next < acceptRetryMax {
		return next
	}
	return acceptRetryMax
}

// logAcceptRetry 记录一次 Accept 退避重试：首次 WARN（这通常是要动 ulimit 的信号），
// 其后降级为 DEBUG，避免 fd 持续紧张时以 1 秒一条的节奏刷满日志。
func (r *runner) logAcceptRetry(err error, delay time.Duration) {
	if r.acceptWarned.CompareAndSwap(false, true) {
		r.log.Warn("TCP accept 暂时失败，稍后重试", "rule", r.rule.Name, "listen", r.listenAddr(),
			"err", err.Error(), "retryMs", delay.Milliseconds())
		return
	}
	r.log.Debug("TCP accept 暂时失败，稍后重试", "rule", r.rule.Name, "listen", r.listenAddr(),
		"err", err.Error(), "retryMs", delay.Milliseconds())
}

func (r *runner) handleTCP(client net.Conn, src string) {
	defer r.wg.Done()
	defer r.perSource.dec(src)
	defer r.activeConns.Add(-1)
	defer r.conns.leave()
	defer client.Close()

	started := time.Now()
	dialer := net.Dialer{Timeout: dialTimeout, Control: r.dialControl}
	// 带上 runner 的 ctx：规则被停掉或改掉时，还在等后端（DNS 解析 + 最长 dialTimeout 的握手）
	// 的拨号立刻返回，而不是让 stop() 的 wg.Wait() 陪它把超时等完。
	upstream, err := dialer.DialContext(r.ctx, "tcp", r.targetAddr())
	if err != nil {
		if r.ctx.Err() != nil {
			return // 规则正在停：这次拨号是被我们自己取消的，不是后端的问题，不记失败
		}
		r.logDialFailed("tcp", client.RemoteAddr().String(), err)
		// 这条连接已经注定失败了。如果对面是浏览器发来的网页请求，回一页统一样式的
		// 错误页再关，免得只看到浏览器自己那句"无法访问此网站"（见 httperr.go）。
		r.replyBackendDown(client)
		return
	}
	defer upstream.Close()

	// 两端都开 keepalive：客户端侧防止半开连接长期占用配额，后端侧让对端消失时拷贝能返回。
	setupTCPConn(client)
	setupTCPConn(upstream)

	r.logConnEstablished("tcp", client.RemoteAddr().String(), &r.firstTCPLogged)
	pipe(r.ctx, client, upstream)
	r.log.Debug("转发连接关闭", "rule", r.rule.Name, "remote", client.RemoteAddr().String(), "target", r.targetAddr(), "proto", "tcp", "ms", time.Since(started).Milliseconds())
}

// ---------- UDP ----------

func (r *runner) startUDP() error {
	network := udpNetwork(r.rule.Family)
	udpAddr, err := net.ResolveUDPAddr(network, r.listenAddr())
	if err != nil {
		r.failed.Store(true)
		return fmt.Errorf("解析 UDP 地址失败: %w", err)
	}
	conn, err := net.ListenUDP(network, udpAddr)
	if err != nil {
		r.failed.Store(true)
		return fmt.Errorf("UDP 监听失败: %w", err)
	}
	r.udpConn = conn
	r.wg.Add(1)
	go r.serveUDP(conn)
	return nil
}

// udpSession 记录一个客户端地址到后端连接的映射。
type udpSession struct {
	upstream *net.UDPConn
	// lastSeen 最近一次有数据报经过这条会话的时间（UnixNano），**两个方向都算**。
	//
	// 只算客户端发来的那一侧是不够的：客户端发一个请求、之后由后端持续往回推的用法
	// （订阅一类的推送、单向的媒体流），客户端那一侧一安静，会话就会在推送途中被当成
	// 空闲摘掉；反过来只往后端送、后端从不回话的用法（日志、指标上报），会话则每隔一个
	// 空闲周期被拆掉重建一次，后端看到的来源端口随之跳变。与常见 NAT 的会话表同一个口径：
	// 任一方向有数据就算活着。
	//
	// 用原子量而不是锁：它由 serveUDP 的读循环与 udpReturn 两个协程各自刷新，
	// 回包方向为此每个数据报去抢一次会话表的锁并不值得。
	lastSeen atomic.Int64
}

// touch 记一次数据报经过。
func (s *udpSession) touch() { s.lastSeen.Store(time.Now().UnixNano()) }

// idleFor 距离最近一次数据报经过有多久了。
func (s *udpSession) idleFor() time.Duration {
	return time.Since(time.Unix(0, s.lastSeen.Load()))
}

// udpBufPool 复用 UDP 数据报缓冲。64 KiB 是单个数据报的理论上限，不能取更小值，
// 而会话在存活期间会一直持有自己的缓冲，因此池化并不降低并发峰值占用；
// 它省掉的是会话频繁建立/销毁时的反复分配——典型如 DNS 转发，
// 每次查询都来自一个新的客户端端口，即一个新会话。
var udpBufPool = sync.Pool{New: func() any { b := make([]byte, udpDatagramMax); return &b }}

func (r *runner) serveUDP(conn *net.UDPConn) {
	defer r.wg.Done()

	sessions := make(map[string]*udpSession)
	var smu sync.Mutex
	bufp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufp)
	buf := *bufp

	// 会话的删除有三处（退出清理、空闲清理、后端读出错），而每删一条都要连带归还一个
	// 模块级名额，所以归还只写在这一个地方。三处各写一遍必然会漏，而漏一次就是名额
	// 永久少一个：泄够 maxConnsTotal 个之后整个模块再也接不进新连接，且没有任何报错。
	//
	// dropLocked 要求调用方持有 smu；drop 是给不持锁的调用方（udpReturn）用的包装。
	// only 非 nil 时只在会话仍是那条后端连接时才动手——那条会话可能已经被空闲清理
	// 摘掉、同一个客户端地址又建了新的一条，此时旧的读循环不该把新会话删掉。
	dropLocked := func(key string, s *udpSession) {
		_ = s.upstream.Close()
		delete(sessions, key)
		r.conns.leave()
		r.perSource.dec(sourceIP(key))
	}
	drop := func(key string, only *net.UDPConn) {
		smu.Lock()
		defer smu.Unlock()
		if s := sessions[key]; s != nil && (only == nil || s.upstream == only) {
			dropLocked(key, s)
		}
	}

	// 退出时（stop 关闭监听或取消 ctx）关闭全部后端连接，立即解除 udpReturn 的阻塞读，
	// 使 wg.Wait 快速返回，避免最长等待一个空闲超时周期。
	defer func() {
		smu.Lock()
		for k, s := range sessions {
			dropLocked(k, s)
		}
		smu.Unlock()
	}()

	// 清理空闲会话。
	//
	// 这个 goroutine 要挂进 r.wg：它碰的是 sessions 与模块级的连接名额（经 dropLocked），
	// 而 stop() 的语义是"返回之后这条规则不再动任何共享状态"。不挂的话 wg.Wait 早早返回，
	// 而它还在后面跑一小会儿——Close() 之后仍有人往总闸上还名额，这类竞态在测试里
	// 表现为"名额数偶尔不对"，在线上则是查不出来的偶发。
	ticker := time.NewTicker(r.udpIdle)
	defer ticker.Stop()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				smu.Lock()
				for k, s := range sessions {
					if s.idleFor() > r.udpIdle {
						dropLocked(k, s)
					}
				}
				smu.Unlock()
			}
		}
	}()

	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			// 与 acceptTCP 同一个道理：读循环一退，这个端口就再也收不到数据报了。
			// 不是 stop() 关的，就得点上 failed，否则总览页会一直说它健康。
			select {
			case <-r.ctx.Done():
			default:
				r.failed.Store(true)
				r.log.Warn("UDP 读取失败，该端口已停止接收数据报", "rule", r.rule.Name,
					"listen", r.listenAddr(), "err", err.Error())
			}
			return
		}
		key := clientAddr.String()

		smu.Lock()
		s := sessions[key]
		if s == nil {
			// 并发上限：活跃会话数达上限时丢弃本次数据报，避免会话表无限膨胀。
			// 与 TCP 同样两道闸，先判本端口的（见 serveTCP 里那段说明）。
			if len(sessions) >= maxConnsPerRunner {
				smu.Unlock()
				r.logCapReached("udp", key)
				continue
			}
			// 单一来源的会话数（审计 N-03）：换源端口就能无限开会话，按 IP 再分一层。
			src := sourceIP(key)
			if r.perSource.inc(src) > maxConnsPerSource {
				r.perSource.dec(src)
				smu.Unlock()
				r.logSourceCapReached("udp", key)
				continue
			}
			if !r.conns.enter() {
				r.perSource.dec(src)
				smu.Unlock()
				r.logTotalCapReached("udp", key)
				continue
			}
			// 目标地址用缓存的解析结果拨号（审计 N-03）：DialUDP 对 IP 地址不做 DNS、也不发包；
			// 目标填域名时，收包循环里的 DNS 解析从"每建一条会话一次"降为"最多 30 秒一次、
			// 单次最长 3 秒"，不再能被一串新源端口反复卡住。
			raddr, rerr := r.resolveUDPTarget()
			var udpUp *net.UDPConn
			derr := rerr
			if derr == nil {
				udpUp, derr = net.DialUDP("udp", nil, raddr)
			}
			if derr != nil {
				r.conns.leave() // 名额已经占了，会话没建起来，就在这里还掉
				r.perSource.dec(src)
				smu.Unlock()
				r.logDialFailed("udp", key, derr)
				continue
			}
			s = &udpSession{upstream: udpUp}
			s.touch()
			sessions[key] = s
			r.logConnEstablished("udp", key, &r.firstUDPLogged)
			r.wg.Add(1)
			go r.udpReturn(conn, s, clientAddr, key, drop)
		}
		s.touch()
		up := s.upstream
		smu.Unlock()

		_, _ = up.Write(buf[:n])
	}
}

// udpReturn 把后端回包写回客户端，直到后端读出错，或会话两个方向都空闲了一个周期。
//
// drop 由 serveUDP 提供：它是唯一会摘掉会话的入口，也是唯一归还模块级名额的地方。
func (r *runner) udpReturn(client *net.UDPConn, s *udpSession, clientAddr *net.UDPAddr, key string, drop func(string, *net.UDPConn)) {
	defer r.wg.Done()
	defer func() {
		r.log.Debug("转发连接关闭", "rule", r.rule.Name, "remote", key, "target", r.targetAddr(), "proto", "udp")
	}()
	upstream := s.upstream
	bufp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufp)
	buf := *bufp
	for {
		select {
		case <-r.ctx.Done():
			return
		default:
		}
		_ = upstream.SetReadDeadline(time.Now().Add(r.udpIdle))
		n, err := upstream.Read(buf)
		if err != nil {
			// 读超时只说明后端这一个周期没回话；客户端那一侧若还在发（只上报、不等回话的用法），
			// 会话就还活着，接着等。见 udpSession.lastSeen。
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && s.idleFor() < r.udpIdle {
				continue
			}
			// 传 upstream 是那个身份判断：这条会话可能已经被空闲清理摘掉、
			// 同一个客户端地址又建了新的一条，不能把新的那条删掉。
			drop(key, upstream)
			return
		}
		s.touch()
		_, _ = client.WriteToUDP(buf[:n], clientAddr)
	}
}

// ---------- 工具 ----------

// copyBufPool 复用回退拷贝路径的缓冲。
// Linux 下 TCP↔TCP 走 splice(2)，io.CopyBuffer 根本不会碰这块缓冲（它先检查
// WriteTo/ReadFrom 快路径）；只有 Windows/macOS 等没有 splice 的平台才真正用到。
// 池化的意义在于把「每条连接每个方向新分配 32 KiB」变成按并发峰值复用：
// 1024 条连接原本意味着 64 MB 一次性分配，且连接结束即成垃圾。
// 池里存 *[]byte 而非 []byte，避免每次 Put 把 slice header 装箱再分配一次。
var copyBufPool = sync.Pool{New: func() any { b := make([]byte, copyBufSize); return &b }}

// pipe 在两个连接间双向转发，直到**两个方向都结束**（或 ctx 取消）。
//
// 拷贝用 io.CopyBuffer 而非手写 Read/Write 循环：Linux 下双方同为 *net.TCPConn 时
// 会走 (*TCPConn).WriteTo → splice(2)，数据在内核管道内直接转移，不进用户态、
// 也不使用这里传入的缓冲；其余平台退化为普通拷贝，缓冲来自 copyBufPool。
//
// 关于空闲超时：旧实现在每次 Read 前重设读超时，代价是每 32 KiB 两次 netpoll 定时器堆操作，
// 且彻底放弃了 splice。更要紧的是它会把「安静但活着」的会话——空闲的 SSH、RDP、
// 数据库长连接——在 5 分钟后误杀。现改为依赖 TCP keepalive 由内核探测对端存活
// （见 setupTCPConn）：splice 期间用户态看不到任何进度，无法在其上实现真正的空闲判定，
// 而 keepalive 正是内核为此提供的机制；判定时长与旧的 300 秒上限相当。
func pipe(ctx context.Context, a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		buf := copyBufPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(dst, src, *buf)
		copyBufPool.Put(buf)
		// 单向读到 EOF 时只关闭写方向：客户端发完请求后 shutdown(SHUT_WR) 是合法且常见的
		// 模式（FTP 数据连接、部分 RPC、nc 管道、无 Content-Length 的 HTTP/1.0 响应），
		// 直接双向关闭会把对端还没发出的响应截断。
		closeWrite(dst)
	}
	go cp(a, b)
	go cp(b, a)

	// 两个方向都结束后才真正关闭连接；ctx 取消（模块重载 / 进程退出）时强制关闭，
	// 以唤醒仍阻塞在读上的方向，否则 runner.stop 的 wg.Wait 会一直等下去。
	remaining := 2
	for remaining > 0 {
		select {
		case <-done:
			remaining--
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
			// 连接已关闭，两个方向正常会立即返回；仍加一秒上限兜底，避免异常情况卡住调用方。
			for ; remaining > 0; remaining-- {
				select {
				case <-done:
				case <-time.After(time.Second):
					return
				}
			}
			return
		}
	}
	_ = a.Close()
	_ = b.Close()
}

// closeWrite 关闭连接的写方向（TCP 半关闭）。非 TCP 连接没有这个语义，直接忽略。
func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// setupTCPConn 为转发用的 TCP 连接开启 keepalive，作为空闲/半开连接的回收机制。
// Linux 下首个探测在静默 tcpKeepAlivePeriod 后发出、之后按同一周期重试（默认 9 次），
// 即约 30 + 9×30 = 300 秒判定对端消失，使阻塞的拷贝返回、连接与协程被释放；
// 与旧实现的 300 秒空闲上限相当，区别是不会误杀仍然存活、只是没有数据的连接。
func setupTCPConn(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(tcpKeepAlivePeriod)
}

func tcpNetwork(family string) string {
	switch family {
	case "v4":
		return "tcp4"
	case "v6":
		return "tcp6"
	default:
		return "tcp"
	}
}

func udpNetwork(family string) string {
	switch family {
	case "v4":
		return "udp4"
	case "v6":
		return "udp6"
	default:
		return "udp"
	}
}
