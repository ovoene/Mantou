package server

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"mantou/internal/auth"
	"mantou/internal/config"
	"mantou/internal/strutil"
)

// initStatusResp 描述面板初始化状态。
//
// 这里**只有** initialized 一个字段，不带版本号：这个接口免鉴权，任何人都能取到它的返回值，
// 而精确版本号足以让人对着漏洞列表挑一个来试，且整个过程不留下任何失败痕迹。
// 版本号已挪到登录之后的 /meta/version（见 registerRoutes）。
//
// initialized 必须留在免鉴权这一侧：前端要靠它决定首屏是画初始化向导还是登录页
// （见 web/src/stores/auth.ts 的 checkInit），而那一刻还没有任何会话。
// 它只泄露"这台机器装过没装过"，没有可利用的粒度。
type initStatusResp struct {
	Initialized bool `json:"initialized"`
}

// handleInitStatus 返回是否已完成初始化（是否需要展示初始化向导）。
func (s *Server) handleInitStatus(c *gin.Context) {
	cfg := s.deps.Config.Snapshot()
	respondOK(c, initStatusResp{Initialized: cfg.Auth.Initialized})
}

// initSetupReq 是初始化向导提交的数据。
type initSetupReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Language string `json:"language"`
}

// panelHasAdmin 判断面板是否已经有管理员账户。
//
// 初始化接口免鉴权，它放不放行完全取决于这个判断，所以刻意**不只看** Initialized 这一个
// 布尔值：那个标记为假而账户仍在时（手改过的配置、一份缺 auth.initialized 键的备份），
// 只看它就等于把「注册管理员」这道门对整个网络打开，而且注册成功会覆盖掉原有账户。
// config.migrate 已经在「从磁盘加载」与「配置导入」两条路上把这个不变量补齐，
// 这里是第二道——两道都在，才不必要求以后每个新增的配置入口都记得补。
func panelHasAdmin(a config.Auth) bool {
	return a.Initialized || a.Username != "" || a.PasswordHash != ""
}

// handleInitSetup 完成首次初始化：设置管理员账号密码。仅在未初始化时可用。
// setupHostSuffixes 局域网专用的域名后缀：公网上没有人能注册它们，也就没法拿来做 DNS 重绑定。
var setupHostSuffixes = []string{".local", ".lan", ".home.arpa", ".internal", ".localdomain", ".home", ".localhost"}

// setupHostAllowed 初始化接口只接受"不可能被外人控制解析"的访问地址。
//
// 为什么：面板还没初始化时，谁先调 /api/init/setup 谁就是管理员。入站防护默认只放局域网，
// 可 DNS 重绑定能绕过它——局域网里的人打开一个恶意网页，那个网页把自己的域名改解析到面板
// 的内网 IP，再用这个人的浏览器去调初始化接口：来源是局域网地址，防火墙放行；Origin 与
// Host 都是那个恶意域名，同源检查也放行。
//
// 能挡住它的是 Host：重绑定攻击用的一定是攻击者自己能控制解析的域名。所以初始化时只认
//   - IP 字面量（含公网 IP：那是访问者自己填的地址，不经任何人的 DNS）；
//   - localhost、不带点的主机名（nas、router），以及 .local / .lan / .home.arpa 等局域网后缀；
//   - 已配置的面板 HTTPS 域名（管理员手改配置写进去的，不是外人能指定的）。
//
// Docker 端口映射、路由器端口转发都不改 Host，不受影响。只有"用公网域名打开一个还没初始化的
// 面板"会被拦，改用 IP 打开一次即可；初始化之后这里不再起作用。
//
// 前端 Setup.vue 的 setupHostLooksAllowed 照这份规则提前给出提示，两处要一起改。
// 它只是提示，放不放行以这里为准；/init/status 刻意不多回字段（免鉴权接口只回 initialized）。
func setupHostAllowed(hostport string, cfg *config.Config) bool {
	host := strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i] // IPv6 区域标识
	}
	host = strings.ToLower(host)
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "localhost" || !strings.Contains(host, ".") {
		return true
	}
	for _, suf := range setupHostSuffixes {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	if cfg != nil && cfg.Panel.HTTPS.Enabled {
		if d, err := normalizePanelDomain(cfg.Panel.HTTPS.Domain); err == nil && d == host {
			return true
		}
	}
	return false
}

func (s *Server) handleInitSetup(c *gin.Context) {
	// Host 检查排在限流之前：它不是"尝试"，不该消耗初始化名额。
	if !setupHostAllowed(c.Request.Host, s.deps.Config.Snapshot()) {
		s.deps.Log.Warn("已拒绝经域名访问的面板初始化请求（防 DNS 重绑定）",
			"host", clipHost(c.Request.Host), "ip", c.ClientIP())
		respondError(c, http.StatusForbidden,
			"为防止恶意网页借你的浏览器抢先注册管理员，初始化只能用 IP 地址或局域网主机名打开面板来完成。"+
				"请改用 http://<面板所在机器的 IP>:<端口> 打开一次；初始化完成后，用域名访问不受影响")
		return
	}
	// 限流：面板暴露在网络中但尚未初始化时，防止被恶意抢注管理员账户。
	// 键与登录同口径按 limitIP 分桶（IPv6 取 /64，审计 L-03）：按整址计数时，
	// 一个 IPv6 来源换个后缀就是一个全新的名额。
	setupKey := limitIP(c.ClientIP())
	if ok, retry := s.setupLimiter.Allowed(setupKey); !ok {
		c.Header("Retry-After", strconv.Itoa(retry))
		respondError(c, http.StatusTooManyRequests, "初始化尝试过于频繁，请稍后再试")
		return
	}
	var req initSetupReq
	if err := c.ShouldBindJSON(&req); err != nil {
		s.setupLimiter.Fail(setupKey)
		respondError(c, http.StatusBadRequest, "请求参数无效")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 3 {
		s.setupLimiter.Fail(setupKey)
		respondError(c, http.StatusBadRequest, "用户名至少 3 个字符")
		return
	}
	// 上限与登录那侧的键长同源（maxLoginUserKeyLen）：这里存进去的值，
	// 之后每次登录都要拿去拼限流键。两处用同一个数，就不会出现"存得进、登录时被截断"。
	if len(req.Username) > maxLoginUserKeyLen {
		s.setupLimiter.Fail(setupKey)
		respondError(c, http.StatusBadRequest, fmt.Sprintf("用户名最多 %d 个字节", maxLoginUserKeyLen))
		return
	}
	if len(req.Password) < minPasswordLen {
		s.setupLimiter.Fail(setupKey)
		respondError(c, http.StatusBadRequest, fmt.Sprintf("密码至少 %d 个字符", minPasswordLen))
		return
	}
	// bcrypt 只取前 72 字节，超过就直接报错（golang.org/x/crypto/bcrypt 从 v0.?? 起
	// 返回 ErrPasswordTooLong 而不是静默截断）。不拦的话，用户填一个长口令得到的是
	// 一句"密码处理失败"的 500——看不出问题在长度上，而这是初始化流程，卡在这里就没有下一步。
	if len(req.Password) > auth.MaxPasswordBytes {
		s.setupLimiter.Fail(setupKey)
		respondError(c, http.StatusBadRequest, fmt.Sprintf("密码最多 %d 个字节（超过的部分不会参与校验）", auth.MaxPasswordBytes))
		return
	}

	cfg := s.deps.Config.Snapshot()
	if panelHasAdmin(cfg.Auth) {
		respondError(c, http.StatusConflict, "面板已初始化")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "密码处理失败")
		return
	}

	// 在写锁内再次校验（修复 TOCTOU 竞态）：
	// 上方快速判断与 bcrypt 之间无互斥，两个不同来源 IP 的并发初始化请求可能同时越过快速判断；
	// 必须在 Config.Update 的 mutate 回调（持写锁）内二次确认，避免后到者覆盖先到者、
	// 或攻击者抢先初始化导致管理员再也无法初始化（已 initialized）。
	// 判定与上方同口径走 panelHasAdmin：两处若不一致，宽的那处就是实际生效的那处。
	var alreadyInit bool
	err = s.deps.Config.Update(func(c *config.Config) {
		if panelHasAdmin(c.Auth) {
			alreadyInit = true
			return
		}
		c.Auth.Username = req.Username
		c.Auth.PasswordHash = hash
		c.Auth.Initialized = true
		if req.Language == "en-US" || req.Language == "zh-CN" {
			c.Settings.Language = req.Language
		}
	})
	if err != nil {
		s.setupLimiter.Fail(setupKey)
		respondError(c, http.StatusInternalServerError, "保存配置失败")
		return
	}
	if alreadyInit {
		respondError(c, http.StatusConflict, "面板已初始化")
		return
	}

	s.deps.Log.Info("面板初始化完成", "username", req.Username)
	respondOK(c, gin.H{"ok": true})
}

// loginReq 是登录请求体。
type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// maxLoginUserKeyLen 登录失败时「用户名」这一项能带多长（字节）。
// 只约束限流键与日志两处，**不约束账号比对**，理由见 handleLogin。
const maxLoginUserKeyLen = 64

// handleLogin 校验账号密码，成功后下发会话 Cookie。
func (s *Server) handleLogin(c *gin.Context) {
	var req loginReq
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "请求参数无效")
		return
	}

	ip := c.ClientIP()
	ipKey := "ip:" + limitIP(ip)
	// 用户名先夹长度，再拿去拼限流键与写日志——**只夹这两处，比对那一侧仍用原值**。
	//
	// 为什么必须夹：这个接口免鉴权，用户名整串由请求方决定（受全局 1 MiB 体积上限约束），
	// 而它会流进两个有放大效应的地方。
	//
	//  1. 限流表。键里含完整用户名，表上限 loginLimiterMaxEntries（4096）条，
	//     且条目要等锁定窗口过去才被清掉。一个接近 1 MiB 的用户名配上 4096 个互不相同的
	//     取值，光键就能占到 GB 级——这台设备的内存预算总共只有几百 MB。
	//
	//  2. 失败日志。下面那行 Warn 会把用户名原样写进控制台与日志文件；2 KiB/值的截断
	//     只发生在内存环形缓冲那一层（见 logx 的 ring handler），落盘这一路没有。
	//     而日志文件是 LogMaxSizeMB=5、LogMaxBackups=0（轮转即丢弃全部历史），
	//     于是几个超长的失败请求就能把既有日志整份轮掉——对一个未鉴权的来源来说，
	//     那等于一条抹掉自身痕迹的路，比多占点内存严重得多。
	//
	// 为什么不夹比对那一侧：夹了就等于给"配置里存着一个超长用户名"的实例判死刑
	//（手改 config.json 存得进去，加载期不校验长度），那种实例会突然再也登不进来。
	// 字符串比对是定长开销、不留存、不放大，让它看原值是安全的。
	userForKey := strutil.Truncate(strings.TrimSpace(req.Username), maxLoginUserKeyLen, "…")
	// 第二个限流键：来源 IP + 被尝试的账户名。
	//
	// 键里刻意含 IP，所以它**不是**"跨 IP 的账户锁定"。那个做法会把「针对已知管理员账户
	// 连续失败」变成一条谁都能打的锁门 DoS：从任意几个地址故意失败几次，真正的管理员就
	// 再也登不进来，而这台面板往往是他恢复访问的唯一入口。取舍是宁可少拦一点。
	//
	// 那它比 ipKey 多挡什么？就一件事：**一次成功登录不会清掉其它账户名的失败史**。
	// 成功时清的是 ipKey 和「这一个账户名」的键，于是同一 IP 上冲着别的账户名的失败计数
	// 会一直累加。在与管理员共用出口 IP 的场景里（NAT、同一局域网），这条让攻击者没法
	// 靠管理员的正常登录把自己的计数反复清零。表满淘汰时两个键各自独立，也算一层冗余。
	//
	// 除此之外它的判定严格弱于 ipKey：同一 IP 的失败 ipKey 全都算，它只算其中一个
	// 账户名那一份，因此永远不会先于 ipKey 触发。别把它当成"按账户限流"来读。
	userKey := "ip:" + limitIP(ip) + ":user:" + userForKey
	// 两个键都要过：ipKey 挡同一来源的爆破（不分账户名），userKey 挡上面那一件事。
	//
	// 用 Acquire 而不是 Allowed：放行与记账之间隔着一次 bcrypt（约百毫秒），只问不占的话，
	// 同一时刻打进来的一批请求全在第一条失败落账之前通过检查，「N 次失败即锁定」
	// 约束不了一次并发突发——并发多少就能猜多少次。Acquire 把进行中的尝试也算进阈值，
	// 占下的名额在下面每一条出口上都要还（Fail / Reset / Release）。
	// 不分来源的兜底限速排在最前（审计 N-02，见 accountThrottle）。
	// 近期成功登录过的来源与防火墙允许名单里的地址不受它约束（见 knownGoodSources）：
	// 否则外面的人持续刷失败，就能让管理员自己也一直拿到 429。
	trusted := s.loginSourceTrusted(ip, ipKey, time.Now())
	if trusted {
		// 跳过全局闸；下面按来源的两道限流照常生效。
	} else if ok, retry := s.accountGate.allow(time.Now()); !ok {
		c.Header("Retry-After", strconv.Itoa(retry))
		respondError(c, http.StatusTooManyRequests, "登录失败次数过多，已临时限速，请稍后再试")
		return
	}
	if ok, retry := s.limiter.Acquire(ipKey); !ok {
		c.Header("Retry-After", strconv.Itoa(retry))
		respondError(c, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后再试")
		return
	}
	if ok, retry := s.limiter.Acquire(userKey); !ok {
		s.limiter.Release(ipKey)
		c.Header("Retry-After", strconv.Itoa(retry))
		respondError(c, http.StatusTooManyRequests, "该账户登录尝试过于频繁，请稍后再试")
		return
	}

	cfg := s.deps.Config.Snapshot()
	if !cfg.Auth.Initialized {
		s.limiter.Release(ipKey)
		s.limiter.Release(userKey)
		respondError(c, http.StatusConflict, "面板尚未初始化")
		return
	}

	// 用户名与密码分别求值、再一起判定：**不能**让用户名不匹配短路掉 bcrypt（审计 S-02）。
	//
	// 短路版本（`名字对得上 && VerifyPassword(...)`）会把"这个用户名存不存在"直接写进
	// 响应耗时里：实测错误用户名 1.24 ms 中位、错误密码 95.4 ms 中位，77 倍、区间零重叠，
	// 单个请求就能 100% 判定，登录限流也拦不住这件事（它限的是次数，不是信息量）。
	//
	// 对策是用名不对的时候也照样跑一遍 bcrypt。故意拿**真实的那个哈希**去比，而不是另造
	// 一个诱饵哈希：这样 cost 一定一致，日后有人改了 bcrypt 代价参数也不会把两条路的耗时
	// 重新拉开。名字不对时 passOK 的结果只是被丢掉，不参与任何判定。
	//
	// 用户名用 subtle.ConstantTimeCompare 而不是 ==：这一处本来就不是耗时差的来源
	//（纳秒级，被 bcrypt 的毫秒级抖动整个吃掉），写成常量时间是为了让"这里不许短路"
	// 这件事在代码上看得出来，避免日后被顺手改回 && 的形状。
	userOK := subtle.ConstantTimeCompare(
		[]byte(strings.TrimSpace(req.Username)), []byte(cfg.Auth.Username)) == 1
	// 同时进行的 bcrypt 有上限（审计 R-03）：accountGate 只在失败**落账之后**才收紧，
	// 分布式来源同时打进来的一批请求在第一条 bcrypt 算完之前全都能通过它，一起把 CPU 拉满。
	// 受信来源（近期登录成功 / 允许名单）不排这个队，理由同上面跳过 accountGate。
	if !trusted && !acquireLoginHash(c.Request.Context()) {
		s.limiter.Release(ipKey)
		s.limiter.Release(userKey)
		c.Header("Retry-After", "2")
		respondError(c, http.StatusTooManyRequests, "登录请求过多，请稍后再试")
		return
	}
	passOK := auth.VerifyPassword(cfg.Auth.PasswordHash, req.Password)
	if !trusted {
		releaseLoginHash()
	}
	if !userOK || !passOK {
		s.limiter.Fail(ipKey)
		s.limiter.Fail(userKey)
		s.accountGate.fail(time.Now())
		s.deps.Log.Warn("登录失败", "username", userForKey, "ip", ip)
		respondError(c, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	s.limiter.Reset(ipKey)
	s.limiter.Reset(userKey)
	s.accountGate.reset()
	s.rememberLoginSource(c, ipKey)

	ttl := time.Duration(cfg.Auth.SessionHours) * time.Hour
	if ttl <= 0 {
		ttl = time.Hour
	}
	token, err := auth.IssueToken(cfg.Auth.JWTSecret, cfg.Auth.Username, ttl)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "签发会话失败")
		return
	}

	// 注册服务端会话状态（"关闭才退、刷新保活"的前提）。
	s.sessions.addWithMeta(token, cfg.Auth.Username, ttl, sessionMeta{IP: ip, UserAgent: c.Request.UserAgent()})

	// 会话 Cookie：不设置 Max-Age，浏览器/标签页关闭即失效（满足"关闭页面自动退出、下次须重新登录"）。
	// JWT 自身仍带 SessionHours 的服务端有效期作为兜底——即便浏览器一直开着，超过该时长也会失效。
	s.setSessionCookie(c, token)
	s.deps.Log.Info("登录成功", "username", cfg.Auth.Username, "ip", ip)
	// 仅通过 HttpOnly+SameSite Cookie 维持会话；不再在响应体下发 Bearer token，
	// 避免 XSS 读取后绕过 CSRF 守卫。前端已仅依赖 Cookie 访问 API。
	respondOK(c, gin.H{
		"username": cfg.Auth.Username,
	})
}

// handleLogout 显式退出：立即删除服务端会话并清除 Cookie。
// loginSourceTrusted 这个来源能否跳过全局登录限速：近期在这台面板上成功登录过，
// 或在入站防护的允许名单里（管理员明确声明信任的地址）。
func (s *Server) loginSourceTrusted(ip, ipKey string, now time.Time) bool {
	if s.knownGood.trusted(ipKey, now) {
		return true
	}
	if s.firewall == nil {
		return false
	}
	l := s.firewall.current()
	parsed := net.ParseIP(ip)
	return l.fw.Enabled && parsed != nil && l.allow.Match(parsed)
}

// rememberLoginSource 记下一次成功登录的来源。
//
// 经本机反向代理进来的请求不记：那时对端恒为回环地址，记下它等于让所有经代理进来的
// 访客一起跳过全局限速（见 panelFirewall.warnLocalProxy）。
func (s *Server) rememberLoginSource(c *gin.Context, ipKey string) {
	if ip := net.ParseIP(c.ClientIP()); ip != nil && ip.IsLoopback() && hasProxyHeaders(c.Request) {
		return
	}
	s.knownGood.remember(ipKey, time.Now())
}

func (s *Server) handleLogout(c *gin.Context) {
	username, _ := c.Get("username")
	if token := s.extractToken(c); token != "" {
		s.sessions.remove(token) // 立即失效，不接受宽限救活（与"主动退出"语义一致）。
	}
	s.deps.Log.Info("退出登录", "username", username, "ip", c.ClientIP())
	s.clearSessionCookies(c)
	respondOK(c, gin.H{"ok": true})
}

// handleSessionClose 由前端"关闭最后一个标签"信标调用（navigator.sendBeacon）。
// 将服务端会话标记为待删除（进入宽限），但【不】清除 Cookie——
// 刷新场景在宽限内复用同一会话会被 valid() 救活（保活）；真正关闭则宽限到期才失效。
// 因此刷新页面不会退出，而关闭最后一个标签（或浏览器）后下次访问须重新登录。
func (s *Server) handleSessionClose(c *gin.Context) {
	if token := s.extractToken(c); token != "" {
		s.sessions.markPendingDelete(token)
	}
	username, _ := c.Get("username")
	s.deps.Log.Info("会话待关闭（宽限）", "username", username, "ip", c.ClientIP())
	respondOK(c, gin.H{"ok": true})
}

// handleMe 返回当前登录用户信息，外加本次会话还剩多少秒（expiresIn）。
// 只回 username：二次验证（Auth.TwoFA）本期未实现，曾经下发的 twoFA 字段前端从未使用，
// 留着只会让"接口说有、界面没有"的假象一直存在。真正实现时再连同界面一起加回来。
//
// expiresIn 是「令牌有效时长」（Auth.SessionHours）剩下的秒数，给前端排一个到期闹钟用：
// 到点之后服务端本来就会拒绝这条会话，但浏览器不会自己知道——页面上没有任何请求要发，
// 于是界面停在原样，直到用户点了什么才被一个 401 弹回登录页。多开的窗口更明显：
// 有的已经跳走、有的还亮着一个能填的表单。
//
// 下发**剩余秒数**而不是绝对时间戳：客户端时钟可以和服务器差上几小时（虚拟机休眠、
// 时区设错、手动改过），拿绝对时间比对等于把这份误差直接算进有效期里。用相对秒数
// 由浏览器换算成自己时间轴上的时刻，误差就只剩一次网络往返。
//
// 取不到（会话不在表里）时**不带**这个字段，而不是回 0：0 会被前端读成"立刻到期"。
// 缺字段则前端退回原来的行为（下次请求被 401 弹走），这是一个安全的降级方向。
func (s *Server) handleMe(c *gin.Context) {
	username, _ := c.Get("username")
	out := gin.H{"username": username}
	if token := s.extractToken(c); token != "" {
		if d, ok := s.sessions.expiresIn(token); ok {
			out["expiresIn"] = int(d.Seconds())
		}
	}
	respondOK(c, out)
}

// setSessionCookie 下发会话 Cookie。
//
// 不设 Max-Age（会话 Cookie，浏览器关闭即失效）；清除走 clearSessionCookies，
// 故这里不再接收 maxAge —— 两个方向的 Cookie 名与 Secure 取值规则并不对称，
// 合成一个函数只会让「清除时要不要按协议选名字」这种问题反复被答错。
//
// Secure 属性与 Cookie 名一律按**本次请求的真实协议**（c.Request.TLS）决定，不读配置：
//   - 面板只有一个监听端口，改 Panel.HTTPS.Enabled 要等重启才换协议。读配置就会在「已保存、
//     尚未重启」这段窗口里给明文连接打上 Secure，浏览器按规范整条丢弃 Set-Cookie，
//     那段时间内谁都登不进来，而日志照样写「登录成功」——正是本次 bug 的同源问题；
//   - 也不看 X-Forwarded-Proto：Router 里 SetTrustedProxies(nil) 是刻意的，任何客户端都能
//     伪造该头，据此决定 Secure 等于把「Cookie 能否在明文里出现」交给攻击者。
//     真正跑在 TLS 反代后面的部署，面板本身收到的是明文连接，此时用非 Secure 的
//     sessionCookie 是唯一能工作的选择。
//
// 顺带把旧名字（sessionCookieLegacy）作废：新会话已落在新名字上，留着旧的只会让浏览器里
// 长期躺着一条谁也不会再用的令牌。明文连接下若那条旧 Cookie 带 Secure（修复前的 HTTPS 时期
// 留下的），这次删除会被浏览器丢弃——删不掉也无妨，它在明文连接上根本不会被发送，
// 而新名字不与它冲突，登录照样成功。
func (s *Server) setSessionCookie(c *gin.Context, token string) {
	secure := c.Request.TLS != nil
	name := sessionCookie
	if secure {
		name = sessionCookieSecure
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(name, token, 0, "/", "", secure, true)
	c.SetCookie(sessionCookieLegacy, "", -1, "/", "", secure, true)
}

// clearSessionCookies 清除全部三个名字的会话 Cookie（显式退出用）。
//
// 为什么都清：协议切换后浏览器可能同时存着多条，只清相符的那条会把其余的留到下次
// 切回去时复活（服务端会话已删，表现为「刚退出就被 401 弹回登录页」的多余往返）。
// 明文连接下清不掉带 Secure 的那些（删除同样是一条 Set-Cookie，会被 Strict Secure Cookies
// 规则丢弃），但它们在明文连接上根本不会被发送，且服务端会话已在调用方删除，不影响正确性。
func (s *Server) clearSessionCookies(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(sessionCookie, "", -1, "/", "", false, true)
	c.SetCookie(sessionCookieSecure, "", -1, "/", "", true, true)
	// 旧名字在两种协议下都可能存在，且明文时期那条不带 Secure、HTTPS 时期那条带 Secure，
	// 各发一条删除，能删掉哪条算哪条。
	c.SetCookie(sessionCookieLegacy, "", -1, "/", "", false, true)
	c.SetCookie(sessionCookieLegacy, "", -1, "/", "", true, true)
}
