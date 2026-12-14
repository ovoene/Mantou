package wol

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"mantou/internal/config"
)

func TestValidateHost(t *testing.T) {
	ok := []string{"", "192.168.1.10", "10.0.0.2", "fe80::1", "fd00::5", "nas", "nas.lan", "my-pc.local", "host_1.home.arpa."}
	for _, h := range ok {
		if err := ValidateHost(h); err != nil {
			t.Errorf("ValidateHost(%q) = %v, want nil", h, err)
		}
	}
	bad := []string{"8.8.8.8", "2001:4860:4860::8888", "http://192.168.1.2", "192.168.1.2:22", "a..b", "空格 主机", strings.Repeat("a", 254)}
	for _, h := range bad {
		if err := ValidateHost(h); err == nil {
			t.Errorf("ValidateHost(%q) = nil, want error", h)
		}
	}
}

func TestParseProcARP(t *testing.T) {
	const table = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:00:00:01     *        eth0
192.168.1.20     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.30     0x1         0x2         AA:BB:CC:DD:EE:FF     *        eth0
192.168.1.31     0x1         0x6         11:22:33:44:55:66     *        eth0
`
	cases := map[string]string{
		"aa-bb-cc-dd-ee-ff": "192.168.1.30", // 大小写、分隔符都不同也要认出来
		"11:22:33:44:55:66": "192.168.1.31", // 0x6 含 0x2（已完成 + 永久）
		"00:00:00:00:00:00": "",             // 未完成的表项不算
		"de:ad:be:ef:00:00": "",
		"not a mac":         "",
	}
	for mac, want := range cases {
		if got := parseProcARP(strings.NewReader(table), mac); got != want {
			t.Errorf("parseProcARP(%q) = %q, want %q", mac, got, want)
		}
	}
}

// fakeClock 可手动推进的时钟。
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestPresence(online *bool) (*presence, *fakeClock) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	p := newPresence()
	p.now = clk.now
	p.lookup = func(string) string { return "" }
	p.probe = func(context.Context, net.IP) probeResult {
		if *online {
			return probeResult{online: true, method: "icmp", rtt: 3 * time.Millisecond}
		}
		return probeResult{}
	}
	return p, clk
}

func TestPresenceWakeUntilOnline(t *testing.T) {
	online := false
	p, clk := newTestPresence(&online)
	dev := config.WOLDevice{ID: "d1", MAC: "AA:BB:CC:DD:EE:FF", Host: "192.168.1.30"}
	if !p.sync([]config.WOLDevice{dev}) {
		t.Fatal("新设备应要求马上探一轮")
	}
	ctx := context.Background()

	p.check(ctx, dev)
	if got := p.get("d1"); got.State != PresenceOffline || got.IP != "192.168.1.30" || got.Source != "host" {
		t.Fatalf("关机状态 = %+v", got)
	}

	p.noteWake("d1")
	if got := p.get("d1").State; got != PresenceWaking {
		t.Fatalf("唤醒后状态 = %q, want waking", got)
	}
	if !p.due("d1", false) {
		t.Fatal("等待唤醒的设备应在加速轮次里被探测")
	}

	// 等待期间再次唤醒（定时唤醒的范围模式）不重置起点。
	clk.add(20 * time.Second)
	p.noteWake("d1")
	p.check(ctx, dev)
	if got := p.get("d1"); got.State != PresenceWaking || got.WakeOutcome != "" {
		t.Fatalf("仍未上线时 = %+v", got)
	}

	clk.add(25 * time.Second)
	online = true
	woke, took := p.check(ctx, dev)
	if !woke || took != 45 {
		t.Fatalf("check = (%v, %d), want (true, 45)", woke, took)
	}
	got := p.get("d1")
	if got.State != PresenceOnline || got.WakeOutcome != WakeOutcomeOnline || got.WakeTookSec != 45 || got.Method != "icmp" || got.LastSeenAt == 0 {
		t.Fatalf("上线后 = %+v", got)
	}
	if p.due("d1", false) {
		t.Fatal("已上线的设备不该再进加速轮次")
	}

	// 已在线时再唤醒：只标「本来就在线」，不开始等待。
	p.noteWake("d1")
	if got := p.get("d1"); got.State != PresenceOnline || got.WakeOutcome != WakeOutcomeAlready {
		t.Fatalf("在线时唤醒 = %+v", got)
	}
}

func TestPresenceWakeTimeout(t *testing.T) {
	online := false
	p, clk := newTestPresence(&online)
	dev := config.WOLDevice{ID: "d1", MAC: "AA:BB:CC:DD:EE:FF", Host: "192.168.1.30"}
	p.sync([]config.WOLDevice{dev})
	p.noteWake("d1")
	clk.add(wakeWatchTimeout + time.Second)
	p.check(context.Background(), dev)
	got := p.get("d1")
	if got.State != PresenceOffline || got.WakeOutcome != WakeOutcomeTimeout {
		t.Fatalf("超时后 = %+v", got)
	}
}

func TestPresenceNoTarget(t *testing.T) {
	online := true
	p, _ := newTestPresence(&online)
	dev := config.WOLDevice{ID: "d1", MAC: "AA:BB:CC:DD:EE:FF"} // 未填地址，ARP 也查不到
	p.sync([]config.WOLDevice{dev})
	p.noteWake("d1")
	p.check(context.Background(), dev)
	got := p.get("d1")
	if got.State != PresenceNone || got.WakeAt != 0 {
		t.Fatalf("无地址可探时 = %+v（不该一直显示唤醒中，也不该在 5 分钟后报超时）", got)
	}
}

func TestPresenceARPRemembered(t *testing.T) {
	online := false
	p, _ := newTestPresence(&online)
	arp := "192.168.1.40"
	p.lookup = func(string) string { return arp }
	dev := config.WOLDevice{ID: "d1", MAC: "AA:BB:CC:DD:EE:FF"}
	p.sync([]config.WOLDevice{dev})
	p.check(context.Background(), dev)
	// 设备关机久了 ARP 表项过期：仍然按记住的地址探测，如实报离线。
	arp = ""
	p.check(context.Background(), dev)
	if got := p.get("d1"); got.State != PresenceOffline || got.IP != "192.168.1.40" || got.Source != "arp" {
		t.Fatalf("ARP 过期后 = %+v", got)
	}
}

func TestPresencePublicHostSkipped(t *testing.T) {
	online := true
	p, _ := newTestPresence(&online)
	probed := false
	p.probe = func(context.Context, net.IP) probeResult { probed = true; return probeResult{online: true} }
	// 手改配置绕过保存期校验，探测期也要拦住。
	dev := config.WOLDevice{ID: "d1", MAC: "AA:BB:CC:DD:EE:FF", Host: "8.8.8.8"}
	p.sync([]config.WOLDevice{dev})
	p.check(context.Background(), dev)
	if probed {
		t.Fatal("公网地址不该被探测")
	}
	if got := p.get("d1"); got.State != PresenceUnknown || got.Err == "" {
		t.Fatalf("公网地址 = %+v", got)
	}
}

func TestPresenceIdentityChangeResets(t *testing.T) {
	online := true
	p, _ := newTestPresence(&online)
	dev := config.WOLDevice{ID: "d1", MAC: "AA:BB:CC:DD:EE:FF", Host: "192.168.1.30"}
	p.sync([]config.WOLDevice{dev})
	p.check(context.Background(), dev)
	if p.get("d1").State != PresenceOnline {
		t.Fatal("应为在线")
	}
	if p.sync([]config.WOLDevice{dev}) {
		t.Fatal("设备未变不该要求重探")
	}
	moved := dev
	moved.Host = "192.168.1.31"
	if !p.sync([]config.WOLDevice{moved}) {
		t.Fatal("地址变了应要求重探")
	}
	if got := p.get("d1").State; got != PresenceUnknown {
		t.Fatalf("改地址后状态 = %q, want unknown（不能沿用旧地址的结论）", got)
	}
	// 用旧身份探出来的结论到达时直接丢弃。
	p.check(context.Background(), dev)
	if got := p.get("d1").State; got != PresenceUnknown {
		t.Fatalf("旧身份的结论被写入：%q", got)
	}
	p.sync(nil)
	if got := p.get("d1"); got.State != PresenceNone {
		t.Fatalf("删除设备后仍有状态：%+v", got)
	}
}

func TestTCPProbeAcceptAndRefuse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("无法监听回环地址:", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	res := tcpProbe(context.Background(), net.ParseIP("127.0.0.1"), []int{port}, 2*time.Second)
	if !res.online || res.method == "" {
		t.Fatalf("监听中的端口：%+v", res)
	}
	_ = ln.Close()
	// 端口关了：对方协议栈立即回 RST，同样说明主机在线。
	res = tcpProbe(context.Background(), net.ParseIP("127.0.0.1"), []int{port}, 3*time.Second)
	if !res.online {
		t.Fatalf("被拒绝的端口也应判在线：%+v", res)
	}
}

func TestModuleLifecycleWithPresence(t *testing.T) {
	m := New(nil, nil)
	m.pres.probe = func(context.Context, net.IP) probeResult { return probeResult{online: true, method: "icmp"} }
	cfg := &config.Config{WOLDevices: []config.WOLDevice{{ID: "d1", MAC: "AA:BB:CC:DD:EE:FF", Host: "192.168.1.30"}}}
	if err := m.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for m.Presence("d1").State != PresenceOnline {
		if time.Now().After(deadline) {
			t.Fatalf("启动后没有探测：%+v", m.Presence("d1"))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	// nil 接收者安全。
	var nm *Module
	_ = nm.Presence("x")
	nm.NoteWake("x")
	nm.ProbeNow()
}

// 回环地址必定应答 ping；拿不到 ICMP 套接字的环境（无 ping_group_range 权限的 CI）跳过。
func TestICMPEchoLoopback(t *testing.T) {
	ok, rtt, supported := icmpEcho(context.Background(), net.ParseIP("127.0.0.1"), time.Second)
	if !supported {
		t.Skip("本机拿不到 ICMP 套接字")
	}
	if !ok {
		t.Fatalf("ping 127.0.0.1 失败（rtt=%v）", rtt)
	}
}
