package webservice

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"
)

// 本文件是 webservice 的主动探测层：不依赖真实流量，按各父项的探测间隔周期性地
// 访问一次后端，把结果写进 linkStatus 供面板显示「前端 → 后端」是否通。
// linkStatus 的唯一写入方就在这里；真实请求路径刻意不回写它，避免高频写锁竞争。

// linkState 记录某子项最近的成功与失败访问，用于判定链接状态。
// LastOK / LastErr 为 Unix 毫秒；LastStatus 为最近一次失败时的 HTTP 状态码（无失败为 0）。
// 该状态现在由「周期主动探测」(runProbe) 写入，与真实流量、10/s 日志限速完全解耦。
type linkState struct {
	LastOK     int64 `json:"lastOK"`
	LastErr    int64 `json:"lastErr"`
	LastStatus int   `json:"lastStatus"`
}

// 探测间隔相关常量：间隔下放到「父项」级别（作用于该父项下所有子项），用户可在 UI 调整，默认 60 秒。
const (
	defaultProbeInterval = 60 * time.Second // 父项未设置（≤0）时使用的默认探测间隔
	minProbeInterval     = 5 * time.Second  // 下限，避免过短间隔打爆后端
	probeSweepInterval   = 2 * time.Second  // 调度心跳：周期性检查各子项是否到期，按各自父项间隔触发
)

// normalizeProbeInterval 将父项配置的秒数规范为合法 time.Duration：≤0→默认；过低→下限。
func normalizeProbeInterval(sec int) time.Duration {
	d := time.Duration(sec) * time.Second
	if d <= 0 {
		return defaultProbeInterval
	}
	if d < minProbeInterval {
		return minProbeInterval
	}
	return d
}

// probeTimeout 单次探测的上下文/客户端超时，防止后端无响应时探测goroutine 长时间挂起。
const probeTimeout = 3 * time.Second

// probeConcurrency 一轮 sweep 里同时在探的子项数上限（见 probeSweep 的说明）。
// 取 8 而不是不设限：探测是纯等待型的，8 个并发已经足以让「一个连不上的后端拖垮同批
// 其余子项排期」这件事消失；而子项数可以到几十上百，全放开会在某个后端整体不可达时
// 一次性起同样多的 goroutine、各握一条连接，对宿主机和对端都不礼貌。
const probeConcurrency = 8

// probeTarget 描述一个待主动探测的子项后端，字段按模式取用其一。
type probeTarget struct {
	childID   string
	typ       string   // proxy / static / redirect
	upstreams []string // 反代：上游 URL 列表（任一可达即视为正常）
	insecure  bool     // 反代：忽略后端 TLS 证书校验
	// 以下三项让反代探测与真实转发出去的请求长得一样（见 probeRequest）：
	entryPath string            // 反代：个性路径，拼在上游路径之后；空串探 "/"
	host      string            // 反代：开了「透传原始 Host」时取第一个前端域名，空串用上游自己的 Host
	headers   map[string]string // 反代：子项配置的自定义请求头（真实转发时也会带上）
	root      string            // 静态：本地根目录
	target    string            // 重定向：目标 URL
	interval  time.Duration     // 该子项所属父项的探测间隔（作用于其下全部子项）
	// service 子项展示名（"父项 / 子项" 格式），用于探测日志的「后端 X 连接正常/访问错误」文案。
	service string
}

// refreshProbeTargets 依据当前启用子项重建主动探测目标清单（反代/静态/重定向 三种模式），
// 返回是否有目标新增、删除或变化。
//
// 每个目标的探测间隔取「其所属父项」的 probeInterval（作用于该父项下全部子项）。
// 仅纳入「已配置后端链接」且开着探测的子项：未配置上游/根目录/目标的子项探了只会误报
// 「访问错误」；关了探测的子项（父项或它自己关了，见 config.WebChild.ProbeEnabledUnder）
// 一律不探，并把它留下的链接状态清掉——否则界面上会一直挂着关掉之前最后那次的结果，
// 看起来像还在探。
//
// 调度表（probeNext）只动变了的那几条：新出现或配置变了的目标删掉排期，下一次 sweep 立即探
// （父项间隔的改动也由此生效）；没变的照旧按原来的期。原先每次都整张重置，于是任何一次
// 保存——哪怕只是改了个主题色——都会把全部后端立刻重探一遍。
//
// 调用方须持 m.mu（probeSweep 在 m.mu 下读 probeTargets）。
func (m *Module) refreshProbeTargets(groups map[string]*wsGroup) bool {
	targets := make([]probeTarget, 0, 8)
	probed := make(map[string]bool, 8)
	for _, g := range groups {
		for _, b := range g.bindings {
			if b.noProbe {
				continue
			}
			pt, ok := buildProbeTarget(b)
			if !ok {
				continue
			}
			targets = append(targets, pt)
			probed[pt.childID] = true
		}
	}

	prev := make(map[string]probeTarget, len(m.probeTargets))
	for _, t := range m.probeTargets {
		prev[t.childID] = t
	}
	changed := len(prev) != len(targets)
	m.probeMu.Lock()
	for _, t := range targets {
		if old, ok := prev[t.childID]; !ok || !reflect.DeepEqual(old, t) {
			delete(m.probeNext, t.childID)
			changed = true
		}
	}
	for id := range m.probeNext {
		if !probed[id] {
			delete(m.probeNext, id)
		}
	}
	m.probeMu.Unlock()
	m.probeTargets = targets

	// 不再探测的子项（删掉的、停用的、关了探测的）：链接状态与日志去重表一并清掉。
	// probed 同时交给 probeAndRecord 核对——这一刻还在路上的那次探测，结果不该再写回来。
	m.statMu.Lock()
	m.probed = probed
	for id := range m.linkStatus {
		if !probed[id] {
			delete(m.linkStatus, id)
		}
	}
	for id := range m.linkLogState {
		if !probed[id] {
			delete(m.linkLogState, id)
		}
	}
	m.statMu.Unlock()
	return changed
}

// buildProbeTarget 把一个子项绑定换成探测目标；没配后端链接（探了只会误报）的返回 false。
func buildProbeTarget(b childBinding) (probeTarget, bool) {
	ch := b.child
	pt := probeTarget{childID: ch.ID, typ: ch.Type, interval: b.probeInterval, service: b.service}
	switch ch.Type {
	case "proxy":
		for _, up := range ch.Upstreams {
			if strings.TrimSpace(up.URL) != "" {
				pt.upstreams = append(pt.upstreams, up.URL)
			}
		}
		if len(pt.upstreams) == 0 {
			return pt, false // 无可用上游，不探测
		}
		pt.insecure = ch.Proxy.InsecureSkipVerify
		pt.entryPath = ch.EntryPath
		pt.headers = ch.Headers
		if ch.Proxy.PreserveHost {
			pt.host = probeHost(ch.Domains)
		}
	case "static":
		if strings.TrimSpace(ch.Static.Root) == "" {
			return pt, false // 未配置根目录，不探测
		}
		pt.root = ch.Static.Root
	case "redirect":
		if strings.TrimSpace(ch.Redirect.Target) == "" {
			return pt, false // 未配置目标，不探测
		}
		pt.target = ch.Redirect.Target
	default:
		return pt, false
	}
	return pt, true
}

// runProbe 调度各子项的主动探测：启动即全量探测一次，之后由 probeSweep 按各子项所属父项的
// 探测间隔分别排期触发；收到 probeKick 时额外立即全量探测（如 Reload 刷新目标后）。
// 与真实流量、日志限速完全解耦，即便站点零访问也能反映「前端到后端是否正常访问」这一健康信号。
func (m *Module) runProbe() {
	defer m.probeWG.Done()
	m.probeSweep(time.Now())
	ticker := time.NewTicker(probeSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.probeStop:
			return
		case <-m.probeKick:
			m.probeSweep(time.Now())
		case <-ticker.C:
			m.probeSweep(time.Now())
		}
	}
}

// probeReasonClass 将探测失败的具体原因归类为可读的「结果类别」，返回形如 "类别：具体原因" 的字符串，
// 供总览程序日志与子项「后端状态」列共用。
//
// 分类不是笼统兜底，而是结合本项目 webservice 探测子系统（proxy/static/redirect 三种模式）真实会抛出的错误逐一分析得出：
//   - HTTP 错误：后端可达但返回 ≥400（proxy 模式下全部上游均 ≥400）。此时 status>0，errMsg 是较早连接的陈旧错误，故以状态码为准。
//   - 超时：3s 探测窗口内未完成 → errMsg 含 timeout / deadline exceeded / i/o timeout（含 TLS 握手超时 "TLS handshake timeout"）。
//   - 证书错误：TLS 握手/校验失败（未开启「忽略证书错误」时）→ errMsg 含 x509 / certificate / tls:。
//   - 不可访问：网络层不可达 → errMsg 含 refused / no such host / no route / network unreachable / connectex / connection failed / connection reset / host is down。
//   - 目录不存在：静态站点根目录缺失 → os.Stat 报 no such file or directory（含 Windows 中文路径报错）。
//   - 配置错误：用户配置缺失或非法 → 未配置上游 / 未配置根目录 / 无可用上游 / 目标 URL 解析失败 / 目标 URL 不合法 / URL 解析异常。
//   - 未知错误（兜底）：极个别未预料的错误串，原样返回，不臆造类别。
//
// 任何分支都不输出「其他情况」这类无信息量的标签。
func probeReasonClass(errMsg string, status int) string {
	// HTTP ≥400 是确定的「后端返回错误」，优先于 errMsg 关键字判定。
	if status > 0 {
		return "HTTP 错误：" + fmt.Sprintf("%d %s", status, http.StatusText(status))
	}
	detail := errMsg
	if detail == "" {
		detail = "无法连接"
	}
	low := strings.ToLower(detail)
	switch {
	case strings.Contains(low, "timeout"), strings.Contains(low, "deadline exceeded"), strings.Contains(low, "i/o timeout"):
		return "超时：" + detail
	case strings.Contains(low, "x509"), strings.Contains(low, "certificate"), strings.Contains(low, "tls:"):
		return "证书错误：" + detail
	case strings.Contains(low, "refused"), strings.Contains(low, "no such host"),
		strings.Contains(low, "no route"), strings.Contains(low, "network unreachable"),
		strings.Contains(low, "network is unreachable"), strings.Contains(low, "connectex"),
		strings.Contains(low, "connection failed"), strings.Contains(low, "connection reset"),
		strings.Contains(low, "host is down"):
		return "不可访问：" + detail
	case strings.Contains(low, "no such file or directory"), strings.Contains(low, "cannot find the path"),
		strings.Contains(low, "系统找不到指定的路径"), strings.Contains(low, "系统找不到指定的文件"):
		return "目录不存在：" + detail
	case strings.Contains(low, "未配置"), strings.Contains(low, "无可用"),
		strings.Contains(low, "目标 url"), strings.Contains(low, "parse "),
		strings.Contains(low, "invalid"), strings.Contains(low, "malformed"):
		return "配置错误：" + detail
	default:
		// 兜底：原样返回，避免臆造类别误导用户。
		return detail
	}
}

// probeSweep 按各子项所属父项的探测间隔，仅对「已到期」的子项执行一次可达性探测并写 linkStatus。
// 调度状态（下次探测时间）存于 probeNext，按 childID 维护；与真实流量、10/s 日志限速完全解耦。
// 在持 m.mu 拷贝目标快照后释放锁再探测/写状态，避免探测（含网络等待）长时间占用模块锁。
//
// 到期的子项**并发探**（上限 probeConcurrency），不再一个接一个。串行版本的问题不是慢，
// 而是慢的那个会把别人的排期一起拖掉：单个子项最坏要 3s × 上游数，而调度心跳是 2 秒，
// 于是一个连不上的后端就足以让同一批里其余子项的「下次探测」推迟到几十秒甚至几分钟之后——
// 界面上那几个子项的后端状态停在旧值，看起来像探测不工作了。各子项的探测之间没有任何
// 共享状态（两个 HTTP 客户端只读复用，结果写入各自的 childID 条目），并发是安全的。
func (m *Module) probeSweep(now time.Time) {
	// 先在一次加锁里把到期的挑出来并排下一次的期，再去探。
	// 排期用的是 sweep 起点那个 now（调度的时钟），与结果时间戳不是一回事，见 probeAndRecord。
	//
	// 读清单与排期必须在同一段 m.mu 里（锁序 m.mu → probeMu，与 refreshProbeTargets 一致）。
	// 分成两段的话，一次 Reload 恰好落在两段之间，这一轮就会拿刷新前的旧清单，把
	// refreshProbeTargets 刚为改动目标清掉的排期按旧间隔又写回去；Reload 随后踢来的那一轮
	// 看到"还没到期"就跳过——新改的探测间隔、刚换的上游、刚重新打开的探测，都要白等一个旧周期
	// （最长 300 秒）才生效。
	m.mu.Lock()
	due := make([]probeTarget, 0, len(m.probeTargets))
	m.probeMu.Lock()
	for _, t := range m.probeTargets {
		if nt, ok := m.probeNext[t.childID]; ok && !now.After(nt) {
			continue // 该子项所属父项的探测间隔未到，跳过
		}
		m.probeNext[t.childID] = now.Add(t.interval)
		due = append(due, t)
	}
	m.probeMu.Unlock()
	m.mu.Unlock()

	switch len(due) {
	case 0:
		return
	case 1:
		m.probeAndRecord(due[0]) // 一个目标不值得起 goroutine
		return
	}
	sem := make(chan struct{}, probeConcurrency)
	var wg sync.WaitGroup
	wg.Add(len(due))
	for _, t := range due {
		sem <- struct{}{}
		go func(t probeTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			m.probeAndRecord(t)
		}(t)
	}
	wg.Wait()
}

// probeAndRecord 探一个子项并把结果写进 linkStatus。
// 每次探测完成后，仅在「链接状态变化」（或首次探测）时：
//  1. 写一条程序日志（Info/正常；Warn/错误+原因）→ 总览页「程序日志」面板；
//  2. 追加一条 AccessEntry（event=probe）到环形缓冲 → 子项日志对话框「后端状态」列。
//
// 两处共用同一 needLog 判定，避免每 60s 重复刷屏；启动 / 新增子项的首次探测会各记一条「初始状态」。
//
// 时间戳取「探完的这一刻」，不是 sweep 的起点：一次探测本身可以耗到 3s × 上游数，
// 用起点的话日志与「后端状态」列上写的是这条结果实际产生之前的时刻，
// 排查时把它与后端自己的日志对时间会对不上。
func (m *Module) probeAndRecord(t probeTarget) {
	ok, status, errMsg := m.probeOne(t)
	ts := time.Now().UnixMilli()
	m.statMu.Lock()
	// 探的这一会儿里，这个子项可能刚被关了探测（或删掉、停用）：refreshProbeTargets 已经把它的
	// 状态清掉，这次结果再写回去，界面上就又冒出一条"关掉之后"的探测结果。
	if !m.probed[t.childID] {
		m.statMu.Unlock()
		return
	}
	st := m.linkStatus[t.childID]
	if ok {
		st.LastOK = ts // 成功：仅刷新 LastOK；即便曾有失败记录，LastOK 更新后 UI 判定为「正常」
	} else {
		st.LastErr = ts
		st.LastStatus = status // 失败状态码（连接失败为 0）
	}
	m.linkStatus[t.childID] = st
	// 链接状态日志去重：仅在状态变化或首次探测时记录一条，避免每 60s 重复刷屏。
	// 启动 / 新增子项的首次探测会进入 if 分支（prev 不存在）。
	prev, logged := m.linkLogState[t.childID]
	needLog := !logged || prev != ok
	if needLog {
		m.linkLogState[t.childID] = ok
	}
	m.statMu.Unlock()
	if !needLog {
		return
	}
	svc := t.service
	if svc == "" {
		svc = t.childID
	}
	// 统一构造 reason：成功时为空；失败时按「结果类别：具体原因」组织
	// （类别取 不可访问 / 超时 / 其他情况），供总览程序日志与子项「后端状态」列共用。
	reason := ""
	if !ok {
		reason = probeReasonClass(errMsg, status)
	}
	// 1) 程序日志：与总览页「程序日志」面板共享的边缘触发记录。
	//    失败行形如「后端 X 不可访问：dial tcp …」，类别即「后端的结果」，冒号后跟具体原因。
	if ok {
		m.log.Info("后端 "+svc+" 连接正常", "childId", t.childID)
	} else {
		m.log.Warn("后端 "+svc+" "+reason, "childId", t.childID, "status", status)
	}
	// 2) 子项日志环形缓冲：同样边缘触发，事件类型 event=probe，
	//    前端「后端状态」列直接渲染 Reason。耗时/来源 IP 对探测无意义，置 0/空。
	m.recordAccess(AccessEntry{
		Time:    ts,
		ChildID: t.childID,
		Service: svc,
		Method:  eventLabel(eventProbe),
		Status:  status,
		DurMS:   0,
		Remote:  "",
		Event:   eventProbe,
		Reason:  reason,
	})
}

// probeOne 按子项模式分发到对应的可达性探测。
// 返回 (ok, status, errMsg)：ok 为探测是否通过；status 为失败时的 HTTP 状态码（连接失败为 0）；
// errMsg 为失败时的可读原因（用于程序日志的「后端 X 访问错误：原因」）。
func (m *Module) probeOne(t probeTarget) (ok bool, status int, errMsg string) {
	switch t.typ {
	case "static":
		ok, errMsg = m.probeStatic(t.root)
		return ok, 0, errMsg
	case "redirect":
		return m.probeRedirect(t.target)
	default: // proxy
		return m.probeProxy(t)
	}
}

// probeHost 「透传原始 Host」开着时探测该带的 Host：第一个非空前端域名。
// 一个都没填（默认站点）时返回空串，退回上游自己的 Host——那种子项接的是任意 Host，
// 没有哪个值比上游地址更能代表真实访客。
func probeHost(domains []string) string {
	for _, d := range domains {
		if d = routeKey(d); d != "" {
			return d
		}
	}
	return ""
}

// probeProxy 对反代上游逐个发起轻量 HTTP GET（**每个上游各 3s 超时**）：任一上游返回 <400 即视为可达；
// 全部上游均连接失败 → 不可达（status=0，记录最后一个 err.Error()）；
// 全部返回 ≥400 → 不可达（记录首个失败码）；errMsg 始终反映最后一次失败的具体原因。
//
// 超时窗口必须**每个上游各算一份**，不能在循环外开一个共用的：共用时第一个上游耗光 3 秒，
// 后面每一个都拿到一个已经过期的 ctx，于是 client.Do 立刻返回 context deadline exceeded。
// 表现是探测报「超时」，而那几个上游可能根本是好的——只不过它们连拨号的机会都没有。
// 这个错法在只有一个上游时完全看不出来（两种写法等价），而多上游正是配了这个功能的人才会有的形态。
//
// 另一半在客户端上：m.probeClient 的 Timeout 同样是 probeTimeout，因此单个上游的总耗时
// 由两道同值的闸共同兜着，最坏情形下整个子项的探测约 3s × 上游数——够长，所以调用方
// （probeSweep）不再串行跑各子项，见那里的说明。
func (m *Module) probeProxy(t probeTarget) (ok bool, status int, errMsg string) {
	if len(t.upstreams) == 0 {
		return false, 0, "未配置上游"
	}
	client := m.probeClient(t.insecure)
	for _, u := range t.upstreams {
		got, code, err := probeUpstream(client, u, t)
		if got {
			return true, code, ""
		}
		if err != "" {
			errMsg = err // 连接错误（拒绝/超时/DNS）或 URL 构造错误，记录最后一个
			continue
		}
		if status == 0 {
			status = code // 记录首个失败码，继续尝试其余上游
		}
	}
	if status == 0 && errMsg == "" {
		errMsg = "无可用上游"
	}
	return false, status, errMsg
}

// probeUpstream 探一个上游。返回 (是否可达, HTTP 状态码, 错误信息)：
// 错误信息非空表示连不上（此时状态码无意义），为空且不可达表示后端回了 ≥400。
//
// 单独一个函数是为了让那句 defer cancel() 落在**每个上游各自**的作用域里：
// 写在 for 循环体内的 defer 要等整个函数返回才执行，攒着的 ctx 与它们的定时器
// 会一直活到最后一个上游探完。
//
// 3xx 算可达：探测客户端不跟随跳转（见 newProbeClient），后端回了跳转就说明它活着、
// 并且认得这个请求。Passw 的入口路径命中时正是 302 + Set-Cookie。
func probeUpstream(client *http.Client, u string, t probeTarget) (ok bool, status int, errMsg string) {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	req, err := probeRequest(ctx, u, t)
	if err != nil {
		// 构造失败的文案里也可能带着拼好的 URL：同样脱敏（没有 req 可比整段，按子串换）。
		return false, 0, redactEntryPath(err.Error(), nil, t.entryPath)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, 0, redactEntryPath(err.Error(), req.URL, t.entryPath)
	}
	resp.Body.Close()
	return resp.StatusCode < 400, resp.StatusCode, ""
}

// entryPathMask 日志与面板里代替真实个性路径的占位。
const entryPathMask = "/<个性路径>"

// redactEntryPath 把错误文案里的个性路径换成占位。
//
// client.Do 的错误是 *url.Error，文案形如 `Get "http://10.0.0.2:8788/<入口>": dial tcp …`，
// 整段 URL 原样在里面。而这句话会进两个地方：程序日志（落盘、会被导出排障）与子项日志的
// 「后端状态」列。个性路径对 Passw 这类后端就是隐藏入口本身——Passw 自己在日志里把它
// 一律脱敏成 <gate>，不能让 Mantou 这一侧把它原样写出去。
//
// 换的是整段 URL 而不是单独找路径子串：个性路径可以很短（"/a"），按子串替换会把
// 错误文案里别处碰巧相同的片段也换掉。url.Error 里的 URL 就是 req.URL.String()
// （没有口令时 stripPassword 原样返回），所以整段匹配是准的；万一没匹配上（将来标准库
// 改了文案格式），再退一步按子串换，宁可误伤措辞也不漏出入口。
//
// 占位在字符串层面拼，不经 url.URL.String()：那会把占位里的中文与尖括号转义成 %XX。
// 也只在「主机之后」那一截里找个性路径——"http://10.0.0.2/10.0.0.2" 这种个性路径，
// 在整串里先碰到的是 "//10.0.0.2" 里的那一个。
func redactEntryPath(msg string, u *url.URL, entryPath string) string {
	if entryPath == "" {
		return msg
	}
	if u == nil {
		return strings.ReplaceAll(msg, entryPath, entryPathMask)
	}
	full := u.String()
	if strings.Contains(msg, full) {
		cut := len(u.Scheme) + len("://")
		if i := strings.IndexByte(full[min(cut, len(full)):], '/'); i >= 0 {
			cut += i
		} else {
			cut = len(full)
		}
		shown := full[:cut] + strings.Replace(full[cut:], entryPath, entryPathMask, 1)
		return strings.ReplaceAll(msg, full, shown)
	}
	return strings.ReplaceAll(msg, entryPath, entryPathMask)
}

// probeRequest 构造对一个上游的探测请求，尽量与真实转发（handler.go 的 Rewrite）一致：
//
//   - 路径：上游 URL 自带路径时与个性路径拼接（与 Rewrite 里 singleJoin 同一口径），
//     否则就是个性路径本身；都没有时探上游 URL 原样（通常是 "/"）。
//     查询串沿用上游 URL 里写的那份。
//   - Host：开了「透传原始 Host」时用前端域名。真实访客到达后端时带的就是它，
//     而后端常按 Host 做白名单（Passw 默认禁止 IP 直连）——探测拿上游 IP 当 Host 去敲，
//     得到的拒绝与真实流量毫无关系。
//   - 自定义请求头：真实转发会带，后端可能凭它鉴权，探测不带就会拿到一个假的 401/403。
//
// 刻意**不**带 X-Forwarded-*：探测没有"原始客户端"可言，凭空编一个只会让后端的
// 访问日志与来源判定多出一条假记录。
func probeRequest(ctx context.Context, raw string, t probeTarget) (*http.Request, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if t.entryPath != "" {
		if u.Path != "" && u.Path != "/" {
			u.Path = singleJoin(u.Path, t.entryPath)
		} else {
			u.Path = t.entryPath
		}
		u.RawPath = ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, v := range t.headers {
		req.Header.Set(k, v)
	}
	// User-Agent 写在自定义头之后：探测请求在后端日志里必须认得出来，不让配置盖掉。
	req.Header.Set("User-Agent", "mantou-health-probe")
	if t.host != "" {
		req.Host = t.host
	}
	return req, nil
}

// probeStatic 静态站点：本地根目录可 stat 即视为可达；失败时返回 os.Stat 的错误信息。
func (m *Module) probeStatic(root string) (ok bool, errMsg string) {
	if strings.TrimSpace(root) == "" {
		return false, "未配置根目录"
	}
	_, err := os.Stat(root)
	if err != nil {
		return false, err.Error()
	}
	return true, ""
}

// probeRedirect 重定向：校验目标为 http/https URL，并对目标主机:端口做轻量 TCP 拨号
// （不实际抓取目标内容，避免对外部站点造成压力），能建立连接即视为可达。
func (m *Module) probeRedirect(target string) (ok bool, status int, errMsg string) {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return false, 0, "目标 URL 解析失败：" + err.Error()
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false, 0, "目标 URL 不合法（需 http/https）"
	}
	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			host = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	// 与反代、HTTP 探测共用同一道拨号闸（审计 S-03）：拦链路本地（云元数据端点）
	// 与面板自己的管理端口。裸 Dialer 的话，这条探测加上 child-status 回显的错误文案，
	// 就是一个能扫内网端口存活的探针。
	conn, err := (&net.Dialer{Control: m.dialGuard}).DialContext(ctx, "tcp", host)
	if err != nil {
		return false, 0, err.Error()
	}
	conn.Close()
	return true, 0, ""
}

// probeClient 返回（并惰性创建）探测用 HTTP 客户端；忽略证书校验与否走不同实例，
// 两者均设 probeTimeout，跨探测复用、只读不写，无并发写冲突。
func (m *Module) probeClient(insecure bool) *http.Client {
	if insecure {
		return m.probeClientInsecure
	}
	return m.probeClientSecure
}

// ChildStatus 返回各子项最近一次的链接状态（childID -> {最近成功时间, 最近失败时间, 失败状态码}）。
// 跨 Reload 保留，便于在「未访问子项」与「活跃但失败」之间区分。
func (m *Module) ChildStatus() map[string]linkState {
	m.statMu.Lock()
	defer m.statMu.Unlock()
	out := make(map[string]linkState, len(m.linkStatus))
	for id, st := range m.linkStatus {
		out[id] = st
	}
	return out
}
