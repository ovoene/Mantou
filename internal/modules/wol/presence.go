package wol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"mantou/internal/config"
	"mantou/internal/ipx"
)

// 在线检测（presence）：定时探测每台设备是否在线，并在唤醒之后持续盯着它，直到上线或超时。
//
// 为什么要有它：魔术包是一次无连接的二层广播，发出去就算「成功」——设备到底醒没醒，
// 发送方自己永远不知道。列表上原来那句「已发送」只说明包离开了本机网卡，
// 用户真正关心的是「电脑开起来了没有」。
//
// 探测手段按代价从低到高：
//  1. ICMP 回显（ping）。Linux / macOS 先用免特权的 ICMP 数据报套接字，不行再试原始套接字；
//     Windows 走系统自带的 IcmpSendEcho（不需要管理员）。
//  2. 对少量常见端口发起 TCP 连接。连上、或被对方**立即拒绝**（RST）都说明主机在线——
//     「拒绝」是对方协议栈回的，关着的机器回不出来。这一步用来兜住禁了 ping 的设备
//     （Windows 默认防火墙就不回 ping，但 445/135 通常对局域网开着）。
//
// 全部只在内存里：重启后第一轮探测（启动即跑）就能补回来，没有理由为它写配置。

const (
	// presenceInterval 常规探测周期。局域网里一轮探测只是一个 ping（不通时再补几个 TCP 握手），
	// 30 秒一次的量对设备与网络都可以忽略，又足够让列表上的状态不显得滞后。
	presenceInterval = 30 * time.Second
	// presenceFastTick 唤醒等待期间的探测节奏：此时用户正看着屏幕等结果，30 秒太慢。
	presenceFastTick = 5 * time.Second
	// wakeWatchTimeout 唤醒后最多等多久。台式机从关机到网卡拿到地址通常 20 秒到 2 分钟，
	// 带自检的服务器或机械硬盘的 NAS 更慢，取 5 分钟。
	wakeWatchTimeout = 5 * time.Minute
	// icmpTimeout / tcpTimeout 单次探测各自的等待上限。局域网往返是毫秒级，
	// 1 秒没有回音基本就是不在；TCP 给 2 秒，因为 Windows 收到 RST 后会重试两次 SYN 才报拒绝。
	icmpTimeout = time.Second
	tcpTimeout  = 2 * time.Second
	// resolveTimeout 主机名解析上限。
	resolveTimeout = 2 * time.Second
	// presenceWorkers 一轮探测的并发上限：200 台设备串行探要好几分钟，全并发又是一次小型扫描。
	presenceWorkers = 8
)

// probePorts TCP 兜底探测的端口：SSH、HTTP(S)、Windows 文件共享与 RPC、远程桌面、
// 群晖管理页、iPhone 同步服务。挑的是「设备开着时大概率有人应答（接受或拒绝）」的端口。
var probePorts = []int{22, 80, 135, 139, 443, 445, 3389, 5000, 62078}

// 在线状态取值。
const (
	PresenceNone    = ""        // 没有可探测的地址（未填写，且 ARP 表里也找不到）
	PresenceUnknown = "unknown" // 有地址但还没探过，或这一轮探测本身出了错（如主机名解析失败）
	PresenceOnline  = "online"
	PresenceOffline = "offline"
	PresenceWaking  = "waking" // 已发出唤醒，正在等它上线
)

// 唤醒等待的结局。
const (
	WakeOutcomeOnline  = "online"  // 等到了
	WakeOutcomeTimeout = "timeout" // 超时仍未上线
	WakeOutcomeAlready = "already" // 唤醒时设备本来就在线
)

// Presence 一台设备的在线状态，供列表展示。时间均为 Unix 秒。
type Presence struct {
	State      string `json:"state"`
	IP         string `json:"ip,omitempty"`     // 实际探测的地址
	Source     string `json:"source,omitempty"` // 地址从哪来：host（用户填写）/ arp（按 MAC 查到）
	Method     string `json:"method,omitempty"` // 判定在线的方式：icmp / tcp:445 …
	RTTMs      int64  `json:"rttMs,omitempty"`
	CheckedAt  int64  `json:"checkedAt,omitempty"`
	LastSeenAt int64  `json:"lastSeenAt,omitempty"` // 最近一次探测到在线的时刻
	Err        string `json:"err,omitempty"`

	WakeAt      int64  `json:"wakeAt,omitempty"`      // 最近一次（被跟踪的）唤醒的发出时刻
	WakeOutcome string `json:"wakeOutcome,omitempty"` // 见 WakeOutcome*；等待中为空
	WakeTookSec int64  `json:"wakeTookSec,omitempty"` // 从唤醒到探测到上线用了多少秒
	// WaitingSec 正在等待时已经等了多少秒。由服务端算好再下发：浏览器的时钟可能和服务器差很多，
	// 拿 wakeAt 在前端相减会把这份误差直接显示出来。WakeAgoSec 同理，是距上次唤醒过去了多久。
	WaitingSec int64 `json:"waitingSec,omitempty"`
	WakeAgoSec int64 `json:"wakeAgoSec,omitempty"`
}

// presenceEntry 一台设备的探测状态。
type presenceEntry struct {
	p          Presence
	online     bool
	watchUntil time.Time // 非零表示正在等待唤醒结果
	// key 生成这条状态时设备的「探测身份」（Host + MAC）。任一变了就整条作废重来：
	// 换了地址还沿用旧的「在线」，等于把另一台机器的状态安到这台头上。
	key string
	// lastIP 按 MAC 查到过的地址。ARP 表项几分钟就会过期，设备关机后再也查不到；
	// 记住它，才能在设备关着时仍然探测（并如实报离线），唤醒后也有地址可盯。
	lastIP string
}

// probeResult 单次探测的结论。
type probeResult struct {
	online bool
	method string
	rtt    time.Duration
}

// probeFunc 探测一个地址。模块里存的是函数值，测试可以换掉它，不必真的去 ping。
type probeFunc func(ctx context.Context, ip net.IP) probeResult

// presence 在线检测的全部状态。挂在 Module 上，用自己的锁，不碰调度那两把。
type presence struct {
	mu      sync.Mutex
	entries map[string]*presenceEntry
	kick    chan struct{} // 容量 1：要求「马上探一轮」，重复投递自动合并
	probe   probeFunc
	lookup  func(mac string) string // 按 MAC 查 ARP 表，查不到返回 ""
	now     func() time.Time
}

func newPresence() *presence {
	return &presence{
		entries: make(map[string]*presenceEntry),
		kick:    make(chan struct{}, 1),
		probe:   probeHost,
		lookup:  lookupARP,
		now:     time.Now,
	}
}

func presenceKey(d config.WOLDevice) string {
	return strings.TrimSpace(d.Host) + "|" + NormalizeMAC(d.MAC)
}

// sync 让状态表与设备清单对齐：删掉已不存在的设备，作废探测身份变了的条目。
// 返回 true 表示有新设备或身份变化，调用方应马上探一轮。
func (p *presence) sync(devices []config.WOLDevice) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	keep := make(map[string]bool, len(devices))
	changed := false
	for i := range devices {
		d := &devices[i]
		keep[d.ID] = true
		e, ok := p.entries[d.ID]
		key := presenceKey(*d)
		if !ok || e.key != key {
			p.entries[d.ID] = &presenceEntry{key: key, p: Presence{State: PresenceUnknown}}
			changed = true
		}
	}
	for id := range p.entries {
		if !keep[id] {
			delete(p.entries, id)
		}
	}
	return changed
}

func (p *presence) signal() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// get 返回一台设备当前的在线状态（拷贝）。
func (p *presence) get(id string) Presence {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[id]
	if !ok {
		return Presence{}
	}
	out := e.p
	now := p.now().Unix()
	if out.WakeAt > 0 && now >= out.WakeAt {
		out.WakeAgoSec = now - out.WakeAt
	}
	if !e.watchUntil.IsZero() && !e.online {
		out.State = PresenceWaking
		out.WaitingSec = out.WakeAgoSec
	}
	return out
}

// noteWake 记一次唤醒：设备不在线时开始等待它上线。
//
// 正在等待时再次唤醒（定时唤醒「时间范围」模式每隔几秒就发一次）不重置起点，
// 否则「用了多少秒」会被不断刷新成几秒；已经在线的设备也不开始等待，只标一句「本来就在线」。
func (p *presence) noteWake(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[id]
	if !ok {
		return
	}
	now := p.now()
	if !e.watchUntil.IsZero() {
		return
	}
	// 只信最近一轮的「在线」：太旧的结论说明这一轮还没轮到它，宁可开始等待。
	if e.online && now.Sub(time.Unix(e.p.CheckedAt, 0)) <= presenceInterval+presenceFastTick {
		e.p.WakeAt = now.Unix()
		e.p.WakeOutcome = WakeOutcomeAlready
		e.p.WakeTookSec = 0
		return
	}
	e.online = false
	e.p.WakeAt = now.Unix()
	e.p.WakeOutcome = ""
	e.p.WakeTookSec = 0
	e.watchUntil = now.Add(wakeWatchTimeout)
}

// due 判断这一轮要不要探这台设备：常规轮次全探，加速轮次只探正在等待唤醒结果的。
func (p *presence) due(id string, full bool) bool {
	if full {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[id]
	return ok && !e.watchUntil.IsZero()
}

// target 决定探哪个地址。返回的 err 是要显示给用户的原因；ip 为 nil 且 err 为 nil 表示无地址可探。
func (p *presence) target(ctx context.Context, d config.WOLDevice) (net.IP, string, error) {
	host := strings.TrimSpace(d.Host)
	if host != "" {
		ip := net.ParseIP(host)
		if ip == nil {
			rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
			addrs, err := net.DefaultResolver.LookupIPAddr(rctx, host)
			cancel()
			if err != nil || len(addrs) == 0 {
				return nil, "host", fmt.Errorf("解析 %s 失败", host)
			}
			// 优先 IPv4：局域网设备的 IPv6 往往只有链路本地地址，不带网卡区域就连不上。
			ip = addrs[0].IP
			for _, a := range addrs {
				if a.IP.To4() != nil {
					ip = a.IP
					break
				}
			}
		}
		if !ipx.IsLAN(ip) {
			return nil, "host", fmt.Errorf("%s 不是内网地址，已跳过探测", ip)
		}
		return ip, "host", nil
	}

	// 未填写：按 MAC 查 ARP 表，查到就记住。
	found := ""
	if p.lookup != nil {
		found = p.lookup(d.MAC)
	}
	p.mu.Lock()
	e := p.entries[d.ID]
	if e != nil {
		if found != "" {
			e.lastIP = found
		} else {
			found = e.lastIP
		}
	}
	p.mu.Unlock()
	if found == "" {
		return nil, "", nil
	}
	ip := net.ParseIP(found)
	if ip == nil || !ipx.IsLAN(ip) {
		return nil, "arp", nil
	}
	return ip, "arp", nil
}

// check 探测一台设备并更新状态，返回本次是否刚确认「唤醒后上线」（供调用方记日志）。
func (p *presence) check(ctx context.Context, d config.WOLDevice) (justWoke bool, took int64) {
	key := presenceKey(d)
	ip, source, err := p.target(ctx, d)
	var res probeResult
	if ip != nil {
		res = p.probe(ctx, ip)
	}
	if ctx.Err() != nil {
		return false, 0 // 模块正在关闭：这一轮的结论不可信，不写
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[d.ID]
	if !ok || e.key != key {
		return false, 0 // 探测期间设备被删或改了地址：结论属于旧身份，丢掉
	}
	now := p.now()
	e.p.CheckedAt = now.Unix()
	e.p.Source = source
	e.p.Err = ""
	e.p.Method = ""
	e.p.RTTMs = 0
	switch {
	case err != nil:
		e.online = false
		e.p.State = PresenceUnknown
		e.p.IP = ""
		e.p.Err = err.Error()
	case ip == nil:
		e.online = false
		e.p.State = PresenceNone
		e.p.IP = ""
	default:
		e.p.IP = ip.String()
		e.online = res.online
		if res.online {
			e.p.State = PresenceOnline
			e.p.Method = res.method
			e.p.RTTMs = res.rtt.Milliseconds()
			e.p.LastSeenAt = now.Unix()
		} else {
			e.p.State = PresenceOffline
		}
	}

	if e.watchUntil.IsZero() {
		return false, 0
	}
	switch {
	case e.online:
		e.watchUntil = time.Time{}
		e.p.WakeOutcome = WakeOutcomeOnline
		e.p.WakeTookSec = now.Unix() - e.p.WakeAt
		if e.p.WakeTookSec < 0 {
			e.p.WakeTookSec = 0
		}
		return true, e.p.WakeTookSec
	case ip == nil:
		// 没有地址可盯：等下去只会在 5 分钟后报一个误导人的「超时」。
		e.watchUntil = time.Time{}
		e.p.WakeAt = 0
	case !now.Before(e.watchUntil):
		e.watchUntil = time.Time{}
		e.p.WakeOutcome = WakeOutcomeTimeout
	}
	return false, 0
}

// probeHost 先 ping，不通再试 TCP。
func probeHost(ctx context.Context, ip net.IP) probeResult {
	if ok, rtt, supported := icmpEcho(ctx, ip, icmpTimeout); supported && ok {
		return probeResult{online: true, method: "icmp", rtt: rtt}
	}
	return tcpProbe(ctx, ip, probePorts, tcpTimeout)
}

// tcpProbe 并发连接若干端口，任一连上或被立即拒绝即判在线。
func tcpProbe(ctx context.Context, ip net.IP, ports []int, timeout time.Duration) probeResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type hit struct {
		port int
		rtt  time.Duration
		ok   bool
	}
	ch := make(chan hit, len(ports))
	start := time.Now()
	var d net.Dialer
	for _, port := range ports {
		go func(port int) {
			conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), fmt.Sprint(port)))
			if err == nil {
				_ = conn.Close()
				ch <- hit{port, time.Since(start), true}
				return
			}
			ch <- hit{port, time.Since(start), isConnRefused(err)}
		}(port)
	}
	for range ports {
		h := <-ch
		if h.ok {
			return probeResult{online: true, method: fmt.Sprintf("tcp:%d", h.port), rtt: h.rtt}
		}
	}
	return probeResult{}
}

// wsaeConnRefused Windows 的 WSAECONNREFUSED。syscall.ECONNREFUSED 在 Windows 上是
// Go 自己编的一个值，与系统实际返回的 10061 对不上，只能按数值认。
const wsaeConnRefused = 10061

func isConnRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var errno syscall.Errno
	if runtime.GOOS == "windows" && errors.As(err, &errno) && uintptr(errno) == wsaeConnRefused {
		return true
	}
	return false
}

// ---- 挂到 Module 上 ----

// Presence 返回设备的在线状态。对 nil 接收者安全（测试里的服务器可能不带 WOL 模块）。
func (m *Module) Presence(id string) Presence {
	if m == nil || m.pres == nil {
		return Presence{}
	}
	return m.pres.get(id)
}

// NoteWake 记一次唤醒：之后加速探测这台设备，直到它上线或等满 5 分钟。
// 手动唤醒、定时唤醒、计划任务唤醒三条路径都调它。对 nil 接收者安全。
func (m *Module) NoteWake(id string) {
	if m == nil || m.pres == nil {
		return
	}
	m.pres.noteWake(id)
	m.pres.signal()
}

// ProbeNow 要求马上探一轮（列表上的「刷新状态」）。对 nil 接收者安全。
func (m *Module) ProbeNow() {
	if m == nil || m.pres == nil {
		return
	}
	m.pres.signal()
}

// presenceLoop 在线检测主循环：启动即探一轮，之后每 30 秒全量探一次；
// 有设备在等唤醒结果时每 5 秒加探那几台；收到 kick 立即全量探一次。
func (m *Module) presenceLoop(ctx context.Context) {
	defer m.presWG.Done()
	tick := time.NewTicker(presenceFastTick)
	defer tick.Stop()
	m.presenceRound(ctx, true)
	lastFull := time.Now()
	for {
		full := false
		select {
		case <-ctx.Done():
			return
		case <-m.pres.kick:
			full = true
		case <-tick.C:
			full = time.Since(lastFull) >= presenceInterval
		}
		if full {
			lastFull = time.Now()
		}
		m.presenceRound(ctx, full)
	}
}

// presenceRound 探一轮。full=false 时只探正在等待唤醒结果的设备。
func (m *Module) presenceRound(ctx context.Context, full bool) {
	m.mu.RLock()
	devices := append([]config.WOLDevice(nil), m.devices...)
	m.mu.RUnlock()

	sem := make(chan struct{}, presenceWorkers)
	var wg sync.WaitGroup
	for _, d := range devices {
		if !m.pres.due(d.ID, full) {
			continue
		}
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(d config.WOLDevice) {
			defer wg.Done()
			defer func() { <-sem }()
			if woke, took := m.pres.check(ctx, d); woke && m.log != nil {
				m.log.Info("网络唤醒：设备已上线", "device", d.Name, "took", fmt.Sprintf("%ds", took))
			}
		}(d)
	}
	wg.Wait()
}
