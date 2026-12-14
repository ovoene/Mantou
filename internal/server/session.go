package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"sync"
	"time"

	"mantou/internal/mapx"
)

// sessionGrace 是"关闭/信标"软注销的宽限期：在宽限内若同一会话有新的鉴权请求到达
// （典型为刷新页面复用同一 Cookie），会话会被救活；宽限到期仍无活动则真正删除。
// 借宽限期即可区分"刷新页面"（保活）与"关闭最后一个标签"（到期失效）。
// 15 秒而不是 5 秒（审计 L-01）：前端现在每次最后一个标签卸载都会发信标（刷新也发），
// 慢网络上一次刷新到第一个鉴权请求可能超过 5 秒，宽限太短会把刷新误判成关闭。
const sessionGrace = 15 * time.Second

// sessionSweepInterval 是后台清扫周期：定期移除已过绝对过期时间的会话记录，
// 避免长期运行后「登录过、到期后再没访问过」的记录在内存映射中持续堆积。
const sessionSweepInterval = 10 * time.Minute

const (
	// sessionMaxEntries 会话表条目上限（审计 R-02）。
	//
	// 这张表的键是令牌哈希，每次登录成功都新增一条，而条目要活到**绝对过期时间**
	// （Auth.SessionHours，默认按小时计）才会被清掉——sweepLoop 每 10 分钟一轮，
	// 且只清绝对过期的那些。于是"反复登录"这一个动作就能把表一路堆上去，中间没有
	// 任何一处拦它：登录限流只在**失败**时记账，成功登录不留痕迹。
	//
	// 这不是未授权访问漏洞（每一条都要先过一次口令校验），而是一条无界内存增长。
	// 面板的部署常态是内存很小的机器（README 给的参考是 128MB 级），
	// 每条会话连键带结构体约 200 字节，堆到几十万条就足以把进程顶死。
	//
	// 上限取得比 loginLimiterMaxEntries（4096）小得多：那张表按 IP 记账、来源可以
	// 任意多，而这张表的每一条都对应一次成功登录，且面板只有一个账号——真实并发
	// 会话是"几个浏览器 / 几台设备"的量级。512 条已远超任何正常用法。
	sessionMaxEntries = 512
	// sessionShrinkFloor 触发 map 重建的最小峰值，理由同 loginLimiterShrinkFloor：
	// 删条目不会让 map 归还桶内存（见 mapx.ShrinkSparse），表被堆满再清空之后，
	// 那块桶数组会一直挂在进程上直到重启。峰值低于该阈值时不值得为此付一次全表拷贝。
	sessionShrinkFloor = 64
)

// sessionEntry 是单条服务端会话状态。
type sessionEntry struct {
	username        string
	expiresAt       time.Time // 绝对过期时间（与 JWT 有效期一致）
	lastSeenAt      time.Time // 最后一次收到本会话鉴权请求的时刻（含后台轮询；表满淘汰时按它排序）
	lastActiveAt    time.Time // 最后一次收到非静默请求（用户操作）的时刻：闲置超时的起点（审计 N-07）
	pendingDeleteAt time.Time // 非零表示已进入"待删除"宽限

	// 以下几项只用于「登录设备」列表（见 list）：让管理员认得出哪条会话是哪台设备，
	// 并能单独把它踢下去。它们不参与任何鉴权判定。
	id        string    // 对外的会话编号：随机生成，与令牌无关，泄露了也推不出令牌
	createdAt time.Time // 登录时刻
	loginIP   string    // 登录时的来源地址
	lastIP    string    // 最近一次请求的来源地址（手机切换网络、笔记本换了 Wi-Fi 时会变）
	userAgent string    // 浏览器标识，前端据此显示「Chrome · Windows」之类
}

// sessionMeta 登录时随会话记下的来源信息。
type sessionMeta struct {
	IP        string
	UserAgent string
}

// sessionUAMax 浏览器标识的保留长度上限。正常的 UA 在 150 字符上下；
// 请求头可以很长，而这张表要常驻内存，没有理由原样存一段几 KB 的头。
const sessionUAMax = 300

// sessionInfo 是「登录设备」列表的一行。时间均为 Unix 秒。
type sessionInfo struct {
	ID           string `json:"id"`
	Current      bool   `json:"current"` // 是不是发起本次请求的这条会话
	CreatedAt    int64  `json:"createdAt"`
	LastActiveAt int64  `json:"lastActiveAt"` // 最近一次用户操作
	LastSeenAt   int64  `json:"lastSeenAt"`   // 最近一次任何请求（含后台轮询）
	ExpiresAt    int64  `json:"expiresAt"`
	LoginIP      string `json:"loginIp"`
	LastIP       string `json:"lastIp"`
	UserAgent    string `json:"userAgent"`
	// Closing 表示这条会话的最后一个标签页已关闭、正处在 15 秒宽限里（刷新会救活它）。
	Closing bool `json:"closing"`
}

func newSessionID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand 在受支持的平台上不会失败；真失败了退回时间戳，只影响编号的不可预测性，
		// 而这个编号本来就不是凭据。
		return hex.EncodeToString([]byte(time.Now().Format("150405.000000000")))
	}
	return hex.EncodeToString(b[:])
}

func clipUA(ua string) string {
	out := make([]rune, 0, len(ua))
	for _, r := range ua {
		if r < 0x20 || r == 0x7f {
			continue // 控制字符不进表，免得前端或日志里显示出怪东西
		}
		out = append(out, r)
		if len(out) >= sessionUAMax {
			break
		}
	}
	return string(out)
}

// sessionRegistry 维护服务端会话状态，使"关闭最后一个标签"可主动失效，
// 而"刷新页面"在宽限内复用同一会话保活。进程级内存存储：重启即全部失效
// （与"关闭即退出"的语义一致，无需持久化）。后台清扫协程随 close() 结束，
// 面板在进程内重启时会新建 registry，旧实例须显式 close 以免协程泄漏。
type sessionRegistry struct {
	mu       sync.RWMutex
	entries  map[string]*sessionEntry
	stop     chan struct{}
	stopOnce sync.Once
	// peak 记录 entries 见过的最大条目数，供 sweep 判断是否该重建 map 以真正释放内存。
	peak int
}

func newSessionRegistry() *sessionRegistry {
	r := &sessionRegistry{
		entries: make(map[string]*sessionEntry),
		stop:    make(chan struct{}),
	}
	go r.sweepLoop()
	return r
}

// sweepLoop 周期性清理已过期会话，直到 close() 关闭 stop 通道。
//
// 这里只按绝对过期时间清，不看闲置超时：闲置阈值来自配置、随时可改，而清扫协程
// 手里没有配置快照。已闲置超时的条目在下一次 valid() 校验时就会被删掉（那条路
// 一定先于任何使用发生），即使永远没有下一次访问，也仍被绝对过期时间兜住，
// 不会无限堆积。为此把配置访问器注入进 registry，只换来一点内存回收提前，不值当。
func (r *sessionRegistry) sweepLoop() {
	ticker := time.NewTicker(sessionSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.stop:
			return
		case now := <-ticker.C:
			r.sweep(now)
		}
	}
}

// sweep 移除已过绝对过期时间的会话。删除只清条目、不缩容，因此清扫后顺带判断一次
// 是否该整表重建——把表堆到上限再放空之后，那块桶内存本来会一直挂着（见
// mapx.ShrinkSparse）。单独成一个方法（而不是留在 sweepLoop 里）是为了让上限与
// 缩容能被直接测到，不必等那 10 分钟的 ticker；与 loginLimiter.sweep 同一形状。
func (r *sessionRegistry) sweep(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, e := range r.entries {
		if now.After(e.expiresAt) {
			delete(r.entries, k)
		}
	}
	r.entries = mapx.ShrinkSparse(r.entries, &r.peak, sessionShrinkFloor)
}

// close 停止后台清扫协程；可安全多次调用。
func (r *sessionRegistry) close() {
	r.stopOnce.Do(func() { close(r.stop) })
}

// sessionKey 用令牌本身的 SHA-256 作为会话键，避免明文/签名落入内存映射。
func sessionKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// add 注册一个新会话（登录成功时调用）。不带来源信息，「登录设备」列表里那几栏为空。
func (r *sessionRegistry) add(token, username string, ttl time.Duration) {
	r.addWithMeta(token, username, ttl, sessionMeta{})
}

// addWithMeta 同 add，同时记下来源地址与浏览器标识。
func (r *sessionRegistry) addWithMeta(token, username string, ttl time.Duration, meta sessionMeta) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	// 先把表压回上限以内再插入——顺序反过来的话，被淘汰的可能正是刚插进去的这一条，
	// 于是登录返回了一个从一开始就无效的令牌。
	r.trimToCap(now)
	r.entries[sessionKey(token)] = &sessionEntry{
		username:     username,
		expiresAt:    now.Add(ttl),
		lastSeenAt:   now,
		lastActiveAt: now,
		id:           newSessionID(),
		createdAt:    now,
		loginIP:      meta.IP,
		lastIP:       meta.IP,
		userAgent:    clipUA(meta.UserAgent),
	}
	if n := len(r.entries); n > r.peak {
		r.peak = n
	}
}

// trimToCap 在插入新会话前把表压回 sessionMaxEntries - 1 条以内；调用方须持有 r.mu。
//
// 淘汰而不是拒绝。拒绝的写法看着更"安全"，实际是把一条内存护栏改造成了拒绝服务的开关：
// 把表填满这件事只需要一份有效凭据就能做到，而一旦满了，管理员自己就再也登不进来。
// 淘汰的取舍与 loginLimiter.evictOne 一致——内存有界优先，代价落在"淘汰哪一条"上。
//
// 不写日志：这张表和 loginLimiter 一样没有 logger，为一条几乎不会触发的分支把它
// 穿进来要改动全部构造点；而真到了 512 条会话，管理员从「别处的会话」计数（见
// revokeAll）也看得见。
func (r *sessionRegistry) trimToCap(now time.Time) {
	if len(r.entries) < sessionMaxEntries {
		return
	}
	// 一、先清已经没救的：绝对过期的，以及宽限已过（关掉最后一个标签页后再没回来）的。
	// 这两类在下一次 valid() 里本来就会被判死，只是没人再来访问，所以一直挂着。
	for k, e := range r.entries {
		if now.After(e.expiresAt) || (!e.pendingDeleteAt.IsZero() && now.After(e.pendingDeleteAt)) {
			delete(r.entries, k)
		}
	}
	// 二、还活着的，从最久没露面的那条开始淘汰。lastSeenAt 每次鉴权请求都会刷新
	// （后台静默轮询也算，见 valid），所以"最久没露面"就是"这个浏览器最可能已经不在了"。
	for len(r.entries) >= sessionMaxEntries {
		var (
			victim string
			found  bool
			oldest time.Time
		)
		for k, e := range r.entries {
			if !found || e.lastSeenAt.Before(oldest) {
				victim, found, oldest = k, true, e.lastSeenAt
			}
		}
		if !found {
			return
		}
		delete(r.entries, victim)
	}
}

// valid 校验会话是否有效，返回其中的用户名。以下情况视为失效（返回 ("", false)）：
//   - 会话不存在（从未登录 / 已退出 / 已失效）；
//   - 已超过绝对过期时间；
//   - 距最后一次请求已超过 idle（闲置超时；idle ≤ 0 表示不启用）；
//   - 已进入待删除宽限且宽限到期（被"关闭最后一个标签"信标触发）。
//
// revive 表示本次请求是否应"救活"处于待删除宽限的会话：
//   - true（如页面刷新、用户主动操作）：宽限内清除宽限标记 → 保活；
//   - false（如后台周期轮询/信标，前端带 X-Mantou-Silent:1）：仅校验、不救活，
//     使「关闭最后一个标签页」能可靠到期失效，不被后台轮询反复复活。
//
// idle 是闲置超时时长，取自配置 Auth.SessionIdleMinutes，由调用方按当次请求的配置
// 快照传入——不缓存在 registry 里，是为了让设置页改完立刻生效，无需重启面板。
// 与 expiresAt 的分工：expiresAt 从登录起算、永不延长，管的是「会话最长能活多久」；
// idle 从 lastActiveAt 起算、每次**用户发起的**请求归零，管的是「多久没人操作就认定人已不在」。
// 后者也给「关闭最后一个窗口即注销」兜底：信标发不出去时（崩溃/强杀/断电）由它收尾。
//
// 两个时间戳分开记（审计 N-07）：lastSeenAt 对静默请求同样刷新，只说明"浏览器还开着"；
// 闲置超时看的是 lastActiveAt，只有非静默请求（revive=true）才推后它。早先闲置超时
// 也看 lastSeenAt，结果只要标签页开着，后台轮询就让会话永远不会闲置过期——
// "离开电脑忘了关页面"正是这个设置要兜住的场景。
func (r *sessionRegistry) valid(token, username string, revive bool, idle time.Duration) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[sessionKey(token)]
	if !ok {
		return "", false
	}
	now := time.Now()
	if now.After(e.expiresAt) {
		delete(r.entries, sessionKey(token))
		return "", false
	}
	if idle > 0 && now.Sub(e.lastActiveAt) > idle {
		delete(r.entries, sessionKey(token))
		return "", false
	}
	// 宽限已过即判失效，不等 markPendingDelete 里那个定时器动手。
	//
	// 两个原因。一是判定必须落在校验路径上：定时器在到期那一刻才被调度，它真正跑起来
	// 之前若有请求进来，光看前面几项会把这个已经该死的会话放过去。
	// 二是它必须挡在下面的"救活"之前，否则一个迟到的刷新（宽限过后才发出）能把
	// 关掉的会话捞回来——那正好是「关闭最后一个窗口即注销」要防的事。
	if !e.pendingDeleteAt.IsZero() && now.After(e.pendingDeleteAt) {
		delete(r.entries, sessionKey(token))
		return "", false
	}
	e.lastSeenAt = now
	if revive {
		e.lastActiveAt = now
	}
	if revive && !e.pendingDeleteAt.IsZero() {
		e.pendingDeleteAt = time.Time{} // 刷新复用 → 救活
	}
	return e.username, true
}

// expiresIn 返回该会话距**绝对过期时间**还剩多久；会话不存在或已过期时返回 (0, false)。
//
// 供 /auth/me 下发给前端排"到期自动退出"的闹钟用。绝对过期时间是从登录那一刻起算、
// 永不延长的上限（见 add / valid），因此它是唯一一个前端可以在本地算准的到期点：
// 闲置超时会被任何一次请求归零，宽限删除取决于用户什么时候关窗口，两者都不可预测。
//
// 只读——不刷新 lastSeenAt、不清除待删除标记。这一点是刻意的：这个访问器会被一个
// 纯粹为了"还剩多久"而发的请求调用，如果它顺手保活，就等于让前端的看门狗自己
// 把闲置超时永远推后，而闲置超时正是"关窗口没发出信标"时的收尾手段。
//
// 单独开一个方法而不是给 valid() 加返回值：valid() 有十来处调用与测试点，
// 为一个只读字段改它的签名，改动面远大于收益。
func (r *sessionRegistry) expiresIn(token string) (time.Duration, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[sessionKey(token)]
	if !ok {
		return 0, false
	}
	d := time.Until(e.expiresAt)
	if d <= 0 {
		return 0, false
	}
	return d, true
}

// live 只读地判断令牌是不是本表里一条仍可使用的会话：存在、未过绝对期限、
// 未过待删除宽限。闲置超时这里不看（阈值在配置里，表手里没有）：宁可多认一条，
// 它的用途是反代去掉面板 Cookie（见 auth.StripPanelCookies），多认只是多删一条。
//
// 不刷新任何时间戳：反代的请求不是面板操作，不该替会话保活。
func (r *sessionRegistry) live(token string) bool {
	if token == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[sessionKey(token)]
	if !ok {
		return false
	}
	now := time.Now()
	if now.After(e.expiresAt) {
		return false
	}
	return e.pendingDeleteAt.IsZero() || !now.After(e.pendingDeleteAt)
}

// remove 立即删除会话（显式退出按钮或用户名变更时调用）。
func (r *sessionRegistry) remove(token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.entries, sessionKey(token))
}

// revokeAll 清空整张会话表，返回被清掉的条数。keep 非空时保留它对应的那一条。
//
// 这是面板唯一的主动失效手段。会话表只在内存里，重启即全部失效，但"重启一次面板"
// 不该是管理员怀疑凭据泄露时唯一能做的事——改密码就该把别处的会话踢下去（见 5-F）。
//
// keep 的作用是把"别处的会话"与"我这条"分开：返回值因此正好是别处的会话数，
// 而"我这条"由调用方换发新令牌来处置（见 rotateCurrentSession）。传空则连自己一起清掉。
func (r *sessionRegistry) revokeAll(keep string) int {
	var keepKey string
	if keep != "" {
		keepKey = sessionKey(keep)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for k := range r.entries {
		if k == keepKey {
			continue
		}
		delete(r.entries, k)
		n++
	}
	return n
}

// markPendingDelete 将会话标记为待删除（进入宽限），并预约宽限到期后物理删除；
// 宽限内若有新鉴权请求（刷新）会经 valid() 清除该标记并被救活。
func (r *sessionRegistry) markPendingDelete(token string) {
	r.mu.Lock()
	e, ok := r.entries[sessionKey(token)]
	if !ok {
		r.mu.Unlock()
		return
	}
	e.pendingDeleteAt = time.Now().Add(sessionGrace)
	r.mu.Unlock()

	time.AfterFunc(sessionGrace, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if cur, ok := r.entries[sessionKey(token)]; ok {
			if !cur.pendingDeleteAt.IsZero() && time.Now().After(cur.pendingDeleteAt) {
				delete(r.entries, sessionKey(token))
			}
		}
	})
}

// meta 返回会话登录时记下的来源信息（换发令牌时沿用，见 rotateCurrentSession）。
func (r *sessionRegistry) meta(token string) (sessionMeta, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[sessionKey(token)]
	if !ok {
		return sessionMeta{}, false
	}
	return sessionMeta{IP: e.loginIP, UserAgent: e.userAgent}, true
}

// noteIP 记下会话最近一次请求的来源地址。鉴权通过之后调用，不改任何时间戳。
func (r *sessionRegistry) noteIP(token, ip string) {
	if ip == "" {
		return
	}
	key := sessionKey(token)
	r.mu.RLock()
	e, ok := r.entries[key]
	same := ok && e.lastIP == ip
	r.mu.RUnlock()
	if !ok || same {
		return // 绝大多数请求走到这里：只拿读锁
	}
	r.mu.Lock()
	if e, ok := r.entries[key]; ok {
		e.lastIP = ip
	}
	r.mu.Unlock()
}

// list 返回仍然有效的会话，当前会话排第一，其余按最近活动倒序。只读，不刷新时间戳。
//
// 「有效」与 valid() 同一口径：未过绝对期限、未闲置超时、待删除宽限未过。
// 已经判死只是还没被清扫的条目不列出来——列出来的每一条都应该是「踢了才会下线」的。
func (r *sessionRegistry) list(current string, idle time.Duration) []sessionInfo {
	var curKey string
	if current != "" {
		curKey = sessionKey(current)
	}
	now := time.Now()
	r.mu.RLock()
	out := make([]sessionInfo, 0, len(r.entries))
	for k, e := range r.entries {
		if now.After(e.expiresAt) {
			continue
		}
		if idle > 0 && now.Sub(e.lastActiveAt) > idle {
			continue
		}
		if !e.pendingDeleteAt.IsZero() && now.After(e.pendingDeleteAt) {
			continue
		}
		out = append(out, sessionInfo{
			ID:           e.id,
			Current:      k == curKey,
			CreatedAt:    e.createdAt.Unix(),
			LastActiveAt: e.lastActiveAt.Unix(),
			LastSeenAt:   e.lastSeenAt.Unix(),
			ExpiresAt:    e.expiresAt.Unix(),
			LoginIP:      e.loginIP,
			LastIP:       e.lastIP,
			UserAgent:    e.userAgent,
			Closing:      !e.pendingDeleteAt.IsZero(),
		})
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Current != out[j].Current {
			return out[i].Current
		}
		if out[i].LastActiveAt != out[j].LastActiveAt {
			return out[i].LastActiveAt > out[j].LastActiveAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// revokeID 按对外编号删除一条会话。keep 是调用方自己的令牌：编号恰好指向它时不删，
// 返回 (false, true)——踢自己应该走「退出登录」，那条路会顺带清掉浏览器里的 Cookie。
// 返回值：removed 是否删掉了，self 是否命中了调用方自己。
func (r *sessionRegistry) revokeID(id, keep string) (removed, self bool) {
	if id == "" {
		return false, false
	}
	var keepKey string
	if keep != "" {
		keepKey = sessionKey(keep)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, e := range r.entries {
		if e.id != id {
			continue
		}
		if k == keepKey {
			return false, true
		}
		delete(r.entries, k)
		return true, false
	}
	return false, false
}
