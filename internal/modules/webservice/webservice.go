package webservice

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mantou/internal/config"
	"mantou/internal/inboundfw"
	"mantou/internal/ipx"
	"mantou/internal/logx"
	"mantou/internal/module"
)

// 本文件是 webservice 模块的骨架：模块状态（Module）、配置装配（Reload）与生命周期
// （New/Close/Status/Stats）。请求处理、监听器、访问日志、主动探测各自拆到同名文件：
//   handler.go   —— 反代 / 静态 / 重定向三类子项处理器与响应包装
//   listener.go  —— 端口监听（listenServer）：绑定、TLS、连接数上限、按 Host 分流
//   accesslog.go —— 访问事件环形缓冲、日志抑制与写速限制
//   probe.go     —— 周期主动探测与链接状态（linkStatus）

// maxConnsPerListener 单个 Web 监听端口允许的并发连接数上限（见 listenServer.start 处的说明）。
const maxConnsPerListener = 2000

// CertResolver 依据 SNI/域名返回可用证书；由证书模块注入，未配置时返回 nil。
type CertResolver func(serverName string) (*tls.Certificate, bool)

// Module 管理 Web 服务（反向代理 / 静态站点 / 重定向）。
// 模型：父项 = 一个 (端口, 地址族) 监听；子项 = 该监听下按前端地址分流到后端的规则。
// 同一 (端口, 地址族) 的多个父项会被聚合到同一监听（正常情况下前端已保证唯一）。
type Module struct {
	mu       sync.Mutex
	log      *logx.Logger
	servers  map[string]*listenServer // key = family|port
	resolver CertResolver
	// live 是 servers 的只读快照，供 Status 无锁读取。
	//
	// 为什么 Status 不能直接读 servers：Reload 关掉一个监听要走 srv.Shutdown，那是**最多 5 秒**
	// 的等待（在途请求或 WebSocket 长连接都会让它等满），而 Reload 全程持 m.mu。
	// Status 从前也取这把锁，于是「保存一次 Web 服务配置」期间 /api/overview 整个卡住——
	// 总览页是用户此刻最可能盯着的那一页，而它卡住的时长与被重建的监听数成正比。
	//
	// 快照里存的是 *listenServer 而不是算好的计数：健康与否是运行期变化的
	// （serve goroutine 退出时会 failed.Store(true)），存成定值就会一直显示保存那一刻的样子。
	// healthy() 是一次原子读，放在读侧算没有代价。
	live atomic.Pointer[[]*listenServer]
	// panelSessionLive 判断一个 Cookie 值是不是本机面板的活会话，由面板注入
	//（见 SetPanelSessionCheck）。原子指针：反代在各自的请求 goroutine 上读它。
	panelSessionLive atomic.Pointer[func(token string) bool]
	// webhookPeer 消息路由模块；与它共用端口时挂成一条域名路由（见 SetWebhookPeer）。
	webhookPeer WebhookPeer
	// closed 使 Close 幂等（见 Close 的说明）。同时保证 Close 之后不再有监听被拉起。
	closed bool

	// panelPort 是面板自己的管理端口，每次 Reload 刷新，供拨号闸读取（见 dialguard.go）。
	//
	// 用原子而不是普通字段：读它的是反代与探测的 Control 钩子，跑在各自的拨号
	// goroutine 上，而写它的是 Reload——那条路持 m.mu，钩子那侧不可能也去取这把锁
	//（Reload 关监听时会占住它数秒，见 live 字段的说明）。
	panelPort atomic.Int64

	// dataDir 本进程的数据目录，供静态站点在运行期复核根目录（见 staticHandlerIn）。
	// 启动时设置一次、之后只读；用原子指针免得与 Reload 构建处理器的协程竞争。
	dataDir atomic.Pointer[string]

	// 运行态统计：独立于 servers 的重建，跨 Reload 保留，避免每次改配置连接数清零。
	statMu sync.Mutex
	conns  map[string]*int64 // childID -> 活跃连接（在途请求）数
	// 访问日志环形缓冲（全局，按 childID 过滤展示）。这是**真环形**：len(access) 即环长，
	// 写入覆盖 accessNext 指向的槽位，稳态不分配、不拷贝。
	//
	// 原实现是 `append` + `access[len-cap:]` 的「伪环形」：每次越界只是把切片头往后挪，
	// 底层数组仍从尾部继续追加，直到容量耗尽才整段重新分配并拷贝——满载时约每 1000 条
	// 就要复制一遍全缓冲（1000 条约 260 KB），且旧数组在被切片引用期间无法回收，
	// 峰值内存接近两倍。日志本身是"写多读少"的旁路数据，不该有这种周期性抖动。
	access     []AccessEntry
	accessNext int // 下一条写入的槽位下标
	accessLen  int // 已填充条数（小于环长表示还没绕满一圈）
	accessCap  int // 目标容量（随「设置 → 日志 → 最大条数」联动，环按需增长到它）
	// 每子项最近一次成功 / 失败访问时间，用于「链接状态」展示（正常 / 失败 / 未访问）。
	linkStatus map[string]linkState
	// 链接状态日志去重：每个 childID 最近一次写入程序日志的状态（true=正常, false=错误）；
	// 探测结果与上次不同时才记录一条，避免每 60s 重复刷屏；启动/新增子项的首次探测也会记录。
	linkLogState map[string]bool
	// probed 当前在探测清单里的子项（由 refreshProbeTargets 维护）。probeAndRecord 据此丢掉
	// 清单刷新前就已出发、回来时子项已不再探测的那次结果。与 linkStatus 同受 statMu 保护。
	probed map[string]bool

	// 日志抑制器：连接/断开按 IP、错误按签名，在 10 分钟窗口内仅记首条，内存有界。
	suppressor *logSuppressor
	// rateLimiter 每 IP 限流的桶表，全部子项共用一张（桶键 = 子项 ID + 来源 IP）。
	// 与上面几项同理：跨 servers 重建保留，保存一次配置不该把所有来源的令牌加满。
	rateLimiter *ipx.IPLimiter
	// scanBan 公网扫描自动封禁的记账表（见 scanban.go）。同样跨 Reload 存活：
	// 一次保存配置不该把正在封禁中的扫描器统统放出来。
	scanBan *scanBanner
	// globalFirewall 服务防护（连接层）的运行态，由 app 装配时注入（见 SetGlobalFirewall）。
	// 它保护本模块的入站连接，与面板入站防护是两套独立机制。
	globalFirewall *inboundfw.Firewall
	// 全局访问日志写速令牌桶：每秒至多记录 logGlobalRPS 条，防海量不同 IP 时写盘/CPU 被打爆。
	logRate *logRateLimiter

	// 周期主动探测：独立于真实流量与 10/s 日志限速，按固定间隔探测各子项后端可达性，
	// 写入 linkStatus，作为「前端到后端是否正常访问」的健康信号（反代/静态/重定向 三种模式统一）。
	probeTargets []probeTarget
	probeStop    chan struct{} // 关闭时通知探测 goroutine 退出
	probeKick    chan struct{} // 非阻塞触发一次立即探测（如 Reload 后刷新目标）
	probeWG      sync.WaitGroup
	// 探测调度状态：childID -> 下次应探测时间；按各子项所属父项的间隔分别排期。
	probeMu   sync.Mutex
	probeNext map[string]time.Time
	// 探测用 HTTP 客户端（按是否忽略后端证书校验区分），超时由 probeTimeout 约束，跨探测复用、只读不写。
	probeClientSecure   *http.Client
	probeClientInsecure *http.Client
}

// childBinding 是聚合到某监听上的一个子项及其展示名。
type childBinding struct {
	service       string
	child         config.WebChild
	probeInterval time.Duration // 该子项所属父项的主动探测间隔（作用于其下全部子项）
	// noProbe 不对这个子项做后端主动探测（父项或子项关了探测，见 config.WebChild.ProbeEnabledUnder）。
	// 写成"不探"而不是"探"：零值要等于"照常探测"，手搓 childBinding 的地方（测试）不必逐个补上。
	noProbe bool
}

// wsGroup 是按 (地址族, 端口) 聚合后的监听配置（父项 + 其下已启用子项）。
type wsGroup struct {
	family    string
	port      int
	bindings  []childBinding
	extRoutes []extRoute // 其它模块挂在这个端口上的域名路由（目前只有消息路由）
	useTLS    bool
	minVer    uint16
}

// extRoute 是外部模块借用本监听的一条域名路由。
// 只放数据不放 http.Handler：groupSignature 用 %+v 生成指纹，
// 把处理器塞进来会让指纹带上一个函数地址，从而"每次 Reload 都像变了"，白白重建监听。
type extRoute struct {
	owner  string // 归属模块，取处理器时用
	domain string
}

// WebhookPeer 是消息路由模块在共享端口上要提供的两件能力。
//
// ReleasePort 存在的原因是重载顺序：本模块的 Reload 排在消息路由之前（见 app.Build），
// 用户刚把两者改成共享时，消息路由手里还攥着那个端口，本模块此刻去绑就是"地址已被占用"，
// 而它要等到本轮稍后才会松手——那一轮结束后端口上没有任何监听，直到下次保存才恢复。
// 所以在绑定共享端口之前先叫它松手，把顺序问题就地解决，不依赖重试也不依赖注册顺序。
type WebhookPeer interface {
	Handler() http.Handler
	ReleasePort(port int) bool
}

// externalHandler 按归属取外部模块注入的处理器。
func (m *Module) externalHandler(owner string) http.Handler {
	if owner == ownerWebhook && m.webhookPeer != nil {
		return m.webhookPeer.Handler()
	}
	return nil
}

// ownerWebhook 是消息路由模块在 extRoute 里的归属标记。
const ownerWebhook = "webhook"

// groupSignature 生成单个监听的配置指纹，用于判断是否需要重建：
// 涵盖地址族、端口、TLS 开关/最低版本与各子项绑定，任一影响运行时行为的字段变更都会改变指纹。
//
// 只管探测的那几项（探测间隔、探测开关）刻意排除在外：它们不改变这条监听怎么接请求，
// 却会让指纹变掉、整条监听关掉重建——拨一下「后端探测」开关就把正在进行的反代连接全断了。
// 探测那一侧的变化由 refreshProbeTargets 自己比对、自己生效，不需要借监听重建。
func groupSignature(g *wsGroup) string {
	cp := *g
	cp.bindings = make([]childBinding, len(g.bindings))
	for i, b := range g.bindings {
		b.probeInterval = 0
		b.noProbe = false
		b.child.ProbeDisabled = false
		cp.bindings[i] = b
	}
	return fmt.Sprintf("%+v", &cp)
}

// New 创建 Web 服务模块。
// SetDataDir 设置数据目录（静态站点运行期校验用）。应在首次 Reload 之前调用。
func (m *Module) SetDataDir(dir string) { m.dataDir.Store(&dir) }

// DataDir 返回 SetDataDir 设置的数据目录；未设置时为空串。
func (m *Module) DataDir() string {
	if p := m.dataDir.Load(); p != nil {
		return *p
	}
	return ""
}

func New(log *logx.Logger) *Module {
	m := &Module{
		log:          log,
		servers:      make(map[string]*listenServer),
		conns:        make(map[string]*int64),
		accessCap:    logx.DefaultLogEntries, // Reload / SetAccessCap 会按实际配置覆盖
		linkStatus:   make(map[string]linkState),
		linkLogState: make(map[string]bool),
		suppressor:   newLogSuppressor(),
		logRate:      newLogRateLimiter(),
		rateLimiter:  ipx.NewIPLimiter(),
		scanBan:      newScanBanner(),
		probeStop:    make(chan struct{}),
		probeKick:    make(chan struct{}, 1),
		probeNext:    make(map[string]time.Time),
	}
	// 探测客户端要在 m 之后建：它们的拨号钩子是 m 的方法（见 dialguard.go），
	// 写在上面那个复合字面量里引用不到 m。
	m.probeClientSecure = m.newProbeClient(false)
	m.probeClientInsecure = m.newProbeClient(true)
	// 启动周期主动探测（独立于真实流量与日志限速），Close 时通过 probeStop 退出并等待。
	m.probeWG.Add(1)
	go m.runProbe()
	return m
}

// newProbeClient 造一个用于主动探测后端的 HTTP 客户端。insecure 为真时不校验后端证书
// （由用户在子项上显式开启）。
//
// 两个客户端都刻意不用 http.ProxyFromEnvironment，理由与反代那条 Transport 完全一样
// （见 handler.go 里 Proxy: nil 处的说明）：探测的目标就是反代要转发过去的那个后端地址，
// 多半在内网，而宿主机上的 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY 通常是给别的用途设的。
// 采信它的话，界面上「后端连接正常」这句话说的其实是"那个第三方代理还活着"——
// 后端早停了也照样显示绿的，而这一栏正是用来判断后端死活的。
//
// 从前这里两侧还各错一半：忽略证书那一版显式写着 ProxyFromEnvironment，另一版没给
// Transport、于是用了同样采信环境变量的 http.DefaultTransport。合成一个构造函数之后，
// 这条红线只有一处、两边不可能再走散。
func (m *Module) newProbeClient(insecure bool) *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		// 与反代 transport 挂同一个拨号钩子（见 buildChildHandler 处的说明）。
		// 探测与真实转发必须走同一条红线：否则一条指向 169.254.169.254（或解析到本机
		// 面板端口）的后端会在面板上显示"链接正常"（探测放行），而实际请求被拨号层拦下——
		// 界面上绿着、访问却是 502，最难排查的正是这种。
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   m.dialGuard,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // 由用户显式开启
	}
	return &http.Client{
		Timeout:   probeTimeout,
		Transport: tr,
		// 不跟随跳转：探的是「这个后端」，3xx 本身就是它活着的回答（probeUpstream 按 <400 判可达）。
		// 跟过去反而探错了对象——目标可能是外站，也可能是一个要凭刚发的 Cookie 才进得去的页面：
		// Passw 的入口路径回 302 + Set-Cookie 跳到 "/"，探测客户端没有 Cookie 罐，
		// 跟过去的 "/" 必然是伪装 404，于是一个完全正常的后端被标成「访问错误 (404)」。
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// SetCertResolver 注入证书解析器（由证书模块提供）。
func (m *Module) SetCertResolver(r CertResolver) {
	m.mu.Lock()
	m.resolver = r
	m.mu.Unlock()
}

// SetWebhookPeer 注入消息路由模块，用于与它共用 80 / 443 监听。
//
// 只注入模块本身、不注入配置：共不共享由 config.WebhookSharesWebServicePort 在 Reload 里现算，
// 两个模块读同一份配置得同一个结论，不存在"一方以为共享、另一方以为独占"的中间态。
func (m *Module) SetWebhookPeer(p WebhookPeer) {
	m.mu.Lock()
	m.webhookPeer = p
	m.mu.Unlock()
}

// SetPanelSessionCheck 注入"这个值是不是本机面板的活会话"的判断，供反代去掉面板 Cookie。
// 由面板在 server.New 里调用；面板进程内重启时会用新的会话表再调一次。
func (m *Module) SetPanelSessionCheck(fn func(token string) bool) {
	if fn == nil {
		m.panelSessionLive.Store(nil)
		return
	}
	m.panelSessionLive.Store(&fn)
}

// panelSessionCheck 返回当前注入的判断；未注入（或 m 为 nil）时返回 nil，此时不删任何 Cookie。
func (m *Module) panelSessionCheck() func(string) bool {
	if m == nil {
		return nil
	}
	if p := m.panelSessionLive.Load(); p != nil {
		return *p
	}
	return nil
}

// SetGlobalFirewall 注入服务防护（连接层）。由 app 装配时调用一次。
//
// 只存指针：封禁表是全局唯一的，Web 服务与消息路由共享同一份，跨 Reload 存活。
// 注入缺失时 listener 退化为不拦截（见 listenServer.start 的 nil 处理），不影响正常服务。
func (m *Module) SetGlobalFirewall(f *inboundfw.Firewall) {
	m.mu.Lock()
	m.globalFirewall = f
	m.mu.Unlock()
}

// Name 实现 module.Module。
func (m *Module) Name() string { return "webservice" }

// Reload 按 (地址族, 端口) 重建监听服务。
// 为避免「任意配置变更（如启用/禁用单个子项）都重启全部监听」造成的连接抖动与启动日志刷屏，
// 改为按监听差异重建：配置未变化的监听保持运行（不重建、不重记「已启动」日志），
// 仅关闭已移除或配置变化的监听，并启动新增的监听。
func (m *Module) Reload(cfg *config.Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		// 已关闭（进程退出 / 自更新替换映像中）：此时再拉起监听会让进程带着占用的端口离场。
		return nil
	}
	// 访问事件环容量随全局「日志最大条数」联动，约束整体内存占用。
	// 设置页保存时也会直接调用 SetAccessCap（不依赖 Reload），改完立即生效。
	m.SetAccessCap(cfg.Settings.Log.MaxEntries)

	// 面板端口交给拨号闸（见 dialguard.go）。必须在下面装配监听之前写：
	// 新建的反代 Transport 一旦开始拨号就会读它，写晚了就有一个窗口是"闸门还不知道
	// 面板端口是几号"。放在这里也顺带覆盖了「用户改了面板端口」那一路——
	// 改设置同样会走 ReloadAll。
	m.panelPort.Store(int64(cfg.Panel.Port))

	// 按 (地址族, 端口) 聚合启用父项下的启用子项。
	groups := make(map[string]*wsGroup)
	var order []string
	present := make(map[string]bool) // 仍存在的子项 ID

	for pi := range cfg.WebServices {
		ws := &cfg.WebServices[pi]
		if !ws.Enabled || ws.Port <= 0 { // 父项关闭 → 其子项全部停用
			continue
		}
		// 运行时防御：Web 服务端口不得与容器自身（面板）端口冲突。
		// 面板必须先绑定其管理端口，若此处抢绑会导致面板进程崩溃、restart 死循环。
		// 即便配置经导入/迁移等渠道绕过了保存期校验，这里也直接跳过该服务并记录告警。
		if ws.Port == cfg.Panel.Port {
			m.log.Warn("Web 服务端口与面板管理端口冲突，已跳过启动", "port", ws.Port, "name", ws.Name)
			continue
		}
		family := normalizeFamily(ws.IPFamily)
		key := fmt.Sprintf("%s|%d", family, ws.Port)
		g := groups[key]
		if g == nil {
			g = &wsGroup{family: family, port: ws.Port}
			groups[key] = g
			order = append(order, key)
		}
		for ci := range ws.Children {
			ch := ws.Children[ci]
			if !ch.Enabled {
				continue
			}
			// 运行时防御第二道：反代后端不得指向本机的面板管理端口。
			//
			// 与上面那条父项端口检查是同一个性质——保存期已经拦过（见
			// validateWebService），这里拦的是**没走过保存期**的配置：导入的备份、
			// 手改的 config.json、旧版本迁移上来的数据。判定与保存期共用
			// config.WebChild.UpstreamTargetingLocalPort，那里写着为什么要拦。
			//
			// 跳过整个子项而不是只摘掉那一条后端：留下的那半份后端列表意味着
			// 用户以为在用的负载均衡少了一个成员，而界面上看不出来。整条跳过
			// 至少会在访问时明确地打不开，跟着这条告警能找到原因。
			if up, ok := ch.UpstreamTargetingLocalPort(cfg.Panel.Port); ok {
				m.log.Warn("Web 服务子项的反代后端指向面板管理端口，已跳过该子项",
					"service", ws.Name, "note", ch.Note, "upstream", up, "panelPort", cfg.Panel.Port)
				continue
			}
			// 子项 ID 是运行期各项台账的键：连接数、访问日志过滤、链接状态、探测排期，
			// 以及每 IP 限流的桶键。撞了 ID，这几样就在几个站点之间混成一份，
			// 而界面上看不出异常——只是数字对不上、日志里出现别的站点的请求。
			//
			// 保存那一路已经保证唯一（见 server.normalizeWebChildIDs），这里拦的是
			// 没走过保存期的配置：导入的备份、手改的 config.json。只告警、不跳过——
			// 混账是可以看懂的错，而跳过等于让一个本来能用的站点直接打不开；
			// 打开那个服务再保存一次就会自动补发新 ID。
			if ch.ID == "" || present[ch.ID] {
				m.log.Warn("Web 服务子项 ID 为空或与别处重复，其连接数/访问日志/限流将与另一子项混在一起，请打开该服务重新保存一次",
					"service", ws.Name, "note", ch.Note, "childId", ch.ID)
			}
			present[ch.ID] = true
			label := ws.Name
			if ch.Note != "" {
				label = strings.TrimSpace(ws.Name + " / " + ch.Note)
				label = strings.TrimPrefix(label, "/ ")
			}
			g.bindings = append(g.bindings, childBinding{service: label, child: ch,
				probeInterval: normalizeProbeInterval(ws.ProbeInterval), noProbe: !ch.ProbeEnabledUnder(*ws)})
			if ch.TLS {
				g.useTLS = true
				if v := tlsMinVersion(ch.TLSMinVersion); v > g.minVer {
					g.minVer = v
				}
			}
		}
	}

	// 消息路由借用本模块的监听：它的端口撞上某个已启用父项时不自己绑，
	// 而是把自己的域名挂成这条监听上的一条路由（判据见 config.WebhookSharesWebServicePort）。
	// 必须在分组循环之后做：只有已经成型的分组才代表"确实会起来的监听"。
	if m.webhookPeer != nil && cfg.WebhookSharesWebServicePort() {
		peerFamily := cfg.WebhookListenFamily()
		for _, g := range groups {
			if g.port != cfg.Webhook.Port || len(g.bindings) == 0 {
				continue
			}
			// 地址族招待不到消息路由那一侧的监听照样挂路由：它确实不是"消息路由本该
			// 自己绑的那个监听"（共用判据已经排除了它，见 WebServiceListenerOnPort），
			// 但同端口上挂着同一个域名，从这一族进来的请求给消息路由处理是对的。
			// 只有真正接手了那一族的监听才需要核对协议口径，所以下面那句告警要挑着发。
			g.extRoutes = append(g.extRoutes, extRoute{owner: ownerWebhook, domain: cfg.Webhook.Domain})
			// TLS 口径不一致时仍然挂上去：这条监听已经定了协议，改不了。
			// 不挂的后果更差——消息路由会转去自己绑同一个端口，直接"地址已被占用"。
			// 保存期已经拦住这种组合，能走到这里只有手改配置一条路，所以留一条告警。
			if config.FamilyServes(g.family, peerFamily) && cfg.Webhook.HTTPS.Enabled != g.useTLS {
				m.log.Warn("消息路由与共用端口的 Web 服务协议不一致，请求可能无法握手",
					"port", g.port, "domain", cfg.Webhook.Domain,
					"webhookHttps", cfg.Webhook.HTTPS.Enabled, "listenerTls", g.useTLS)
			}
		}
	}

	// 裁剪已不存在子项的连接计数，保证运行态映射只保留当前子项，
	// 内存随子项数有界（即便长期启停/增删子项也不会无限累计）。
	// 链接状态由下面的 refreshProbeTargets 按"是否还在探测"一并裁剪（范围更大：
	// 关了探测、没配后端的子项也清），这里不再单独裁一遍。
	m.pruneConns(present)

	// 期望监听指纹：配置完全一致的监听无需重建。
	//
	// 刻意**不**在函数开头用「整份 WebServices 的指纹与上次相同就直接 return」来抄近路
	//（曾有一个只写不读的 m.sig 字段就是为此埋的，已随本次修复删除）：
	//   1. 任意设置保存都会触发 ReloadAll，其中 SetAccessCap（访问日志容量）来自
	//      Settings.Log，不在 WebServices 指纹覆盖范围内，早退会让该设置永不生效；
	//   2. 上一轮绑定失败的监听会以「不健康」状态留在 m.servers 里等下次 Reload 重试，
	//      早退会让它永远失去重试机会（端口被占用后哪怕占用方已退出也起不来）。
	// 真正省下"无谓重建"的是下面的**逐监听**指纹比对：配置未变且健康的监听不会被关闭，
	// 因此改一个无关的外观设置不会切断任何反代连接——这一点本就已经成立。
	desiredSig := make(map[string]string, len(groups))
	for key, g := range groups {
		desiredSig[key] = groupSignature(g)
	}

	// 刷新主动探测目标：依据当前启用的子项重建清单（仅含已配置后端链接、且开着探测的子项）。
	// 排在快速路径之前：探测开关与探测间隔不进监听指纹（见 groupSignature），只改了它们的
	// 那次保存会走快速路径直接返回——放在后面的话，这类改动就永远不生效。
	// 有目标变了才踢一下，让改动立即反映出来，不必等一个完整的探测周期；
	// 什么都没变（保存了一个无关的设置）就不踢，免得每次保存都把所有后端重探一遍。
	if m.refreshProbeTargets(groups) {
		select {
		case m.probeKick <- struct{}{}:
		default:
		}
	}

	// 快速路径：期望监听集合与现状完全一致且均健康 → 无需任何变更，直接返回。
	if len(groups) == len(m.servers) {
		allSame := true
		for key := range groups {
			s, ok := m.servers[key]
			if !ok || s.sig != desiredSig[key] || !s.healthy() {
				allSame = false
				break
			}
		}
		if allSame {
			return nil
		}
	}

	// 关闭并移除：已不存在、配置已变化（需重建路由/TLS），或不健康（需重建重试）的监听。
	//
	// 并发关而不是逐个关：单个 s.close() 里那个 srv.Shutdown 最多等 5 秒，串行起来
	// 就是 5 秒 × 监听数，而这段时间用户的「保存」请求一直悬着（页面上是转圈的按钮）。
	// 各监听的 close 只碰自己那一份状态（自己的 srv / ln / 连接台账 / 连接池），
	// 唯一共享的是那个并发安全的 logger，所以同时关是安全的。
	var stale []*listenServer
	for key, s := range m.servers {
		if _, wanted := groups[key]; !wanted || s.sig != desiredSig[key] || !s.healthy() {
			stale = append(stale, s)
			delete(m.servers, key)
		}
	}
	closeListeners(stale)

	// 启动新增或重建的监听；配置未变的已有监听保持运行（不重建、不重记启动日志）。
	for _, key := range order {
		if _, exists := m.servers[key]; exists {
			continue // 配置未变，保留原监听
		}
		g := groups[key]
		if len(g.bindings) == 0 {
			continue
		}
		// 共享端口：先叫消息路由松手，再绑（原因见 WebhookPeer 的说明）。
		if len(g.extRoutes) > 0 && m.webhookPeer != nil {
			m.webhookPeer.ReleasePort(g.port)
		}
		s := newListenServer(g, m.resolver, m, m.log)
		s.sig = desiredSig[key]
		if err := s.start(); err != nil {
			m.log.Error("Web 服务启动失败", "listen", s.addr, "err", err.Error())
			m.servers[key] = s // 仍登记，Status 反映不健康
			continue
		}
		m.servers[key] = s
	}
	m.publishLive()
	return nil
}

// normalizeFamily 归一化地址族，未知值按双栈处理。
// 口径归 config 一处所有：这个值既决定建几个监听，也决定消息路由能不能共用端口，
// 两边差一点就会出现"端口被抢"或"根本没人监听"（见 config.NormalizeIPFamily）。
func normalizeFamily(f string) string { return config.NormalizeIPFamily(f) }

// tlsMinVersion 将配置中的版本字符串映射为 crypto/tls 常量。
//
// 只认 1.3，其余一律 1.2（含空值与任何无法识别的写法）。刻意不给 1.0/1.1 留分支：
// 保存接口只接受 1.2/1.3（validateWebService），加载期又把非 1.3 的值统一抬到 1.2
// （config/store.go 的 Load），所以那两个值到不了这里；真到了也说明上游的收紧被拆掉了，
// 此时按 1.2 兜底才是对的方向（审计 L-06）。
func tlsMinVersion(s string) uint16 {
	if strings.TrimSpace(s) == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// Close 关闭全部 Web 服务，并停止周期主动探测 goroutine（等待其退出，避免写已释放状态）。
// 可重复调用：第二次及以后为空操作。自更新路径会先显式关闭模块再 exec 新二进制，
// exec 失败返回时 defer 里还会再关一次，若不做幂等，close(m.probeStop) 会因重复关闭 channel 而 panic。
func (m *Module) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	all := make([]*listenServer, 0, len(m.servers))
	for key, s := range m.servers {
		all = append(all, s)
		delete(m.servers, key)
	}
	m.publishLive()
	closeListeners(all) // 并发关，理由同 Reload 里那处
	close(m.probeStop)  // 通知探测 goroutine 退出
	m.mu.Unlock()
	m.probeWG.Wait() // 等待探测 goroutine 完全退出后再返回
	// 主动探测那两个客户端的连接池同样要自己关（与 listener.close 里同一个道理：Go 不会
	// 因为 Transport 没人引用了就关掉它池子里的空闲 socket，得等 IdleConnTimeout 90 秒到期）。
	// 这里比监听那处更该收：自更新路径会先关模块再 exec 新二进制，留着的话新老进程会
	// 在那 90 秒里同时握着连向同一批后端的连接。
	//
	// 从前这一步做不了：那时 probeClientSecure 没给 Transport，用的是共享的
	// http.DefaultTransport，在它上面调 CloseIdleConnections 会把在线更新、通知推送、
	// DDNS 正在复用的连接一并关掉，是净损失。现在两个客户端各有自己的 Transport
	// （见 newProbeClient），关的只是自己那一份。
	//
	// 位置必须在 probeWG.Wait() 之后——那笔"往后变空闲的也关掉"的标记会被新请求清掉，
	// 探测 goroutine 还活着就等于这一步可能白做。
	m.probeClientSecure.CloseIdleConnections()
	m.probeClientInsecure.CloseIdleConnections()
	return nil
}

// publishLive 把当前监听集合发布成一份只读快照，供 Status 无锁读取。
// **调用方须持有 m.mu**，且必须在每一次改动 m.servers 之后调用一次。
func (m *Module) publishLive() {
	out := make([]*listenServer, 0, len(m.servers))
	for _, s := range m.servers {
		out = append(out, s)
	}
	m.live.Store(&out)
}

// closeListeners 并发关掉一批监听，全部收尾后才返回。
// 空切片直接返回，不起 goroutine 也不建 WaitGroup。
func closeListeners(list []*listenServer) {
	if len(list) == 0 {
		return
	}
	if len(list) == 1 {
		list[0].close()
		return
	}
	var wg sync.WaitGroup
	wg.Add(len(list))
	for _, s := range list {
		go func(s *listenServer) {
			defer wg.Done()
			s.close()
		}(s)
	}
	wg.Wait()
}

// Status 实现 module.StatusReporter。
//
// 读的是 live 那份快照，不取 m.mu：Reload / Close 期间那把锁可能被 srv.Shutdown 占住数秒
// （见 live 字段的说明），而总览页每隔几秒就要问一次本模块的状态。
func (m *Module) Status() module.Status {
	var servers []*listenServer
	if p := m.live.Load(); p != nil {
		servers = *p
	}
	active, healthy := 0, true
	for _, s := range servers {
		if s.healthy() {
			active++
		} else {
			healthy = false
		}
	}
	return module.Status{
		Name:    "webservice",
		Total:   len(servers),
		Active:  active,
		Healthy: healthy,
	}
}

// Stats 返回每个子项当前的活跃连接数（childID -> count）。
func (m *Module) Stats() map[string]int64 {
	m.statMu.Lock()
	defer m.statMu.Unlock()
	out := make(map[string]int64, len(m.conns))
	for id, c := range m.conns {
		out[id] = atomic.LoadInt64(c)
	}
	return out
}

// connCounter 取（或惰性创建）某子项的连接计数器；同一 childID 复用同一指针，
// 使得跨 Reload 与旧服务在途请求对计数的增减保持一致。
func (m *Module) connCounter(childID string) *int64 {
	m.statMu.Lock()
	defer m.statMu.Unlock()
	c, ok := m.conns[childID]
	if !ok {
		c = new(int64)
		m.conns[childID] = c
	}
	return c
}

// pruneConns 删除不再存在的子项的连接计数（在途请求仍持有原指针，删除无副作用）。
func (m *Module) pruneConns(present map[string]bool) {
	m.statMu.Lock()
	defer m.statMu.Unlock()
	for id := range m.conns {
		if !present[id] {
			delete(m.conns, id)
		}
	}
}

// PanelSessionCheckForTest 仅供其他包的测试检查注入结果。
func (m *Module) PanelSessionCheckForTest() func(string) bool { return m.panelSessionCheck() }
