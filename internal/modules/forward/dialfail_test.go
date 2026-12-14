package forward

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// IPv6 来源按 /64 归桶：同一个 /64 里换后缀不能换出新的"来源"额度。
func TestSourceIPBucketsIPv6By64(t *testing.T) {
	cases := map[string]string{
		"[2001:db8:1:2::1]:5000":      "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff::9]:6000": "2001:db8:1:2::/64",
		"[fe80::1%eth0]:7000":         "fe80::/64",
		"203.0.113.7:8000":            "203.0.113.7",
		"[::ffff:203.0.113.7]:8000":   "203.0.113.7",
		"not-an-address":              "not-an-address",
		"[2001:db8:1:3::1]:5000":      "2001:db8:1:3::/64",
	}
	for in, want := range cases {
		if got := sourceIP(in); got != want {
			t.Errorf("sourceIP(%q) = %q，应为 %q", in, got, want)
		}
	}
}

func TestLogThrottle(t *testing.T) {
	var l logThrottle
	now := time.Unix(1_000_000, 0)
	if ok, n := l.allow(now, time.Minute); !ok || n != 0 {
		t.Fatalf("第一条应放行且没有被压下的：ok=%v n=%d", ok, n)
	}
	for i := 1; i <= 5; i++ {
		if ok, _ := l.allow(now.Add(time.Duration(i)*time.Second), time.Minute); ok {
			t.Fatalf("间隔内的第 %d 条不应放行", i)
		}
	}
	if ok, n := l.allow(now.Add(time.Minute), time.Minute); !ok || n != 5 {
		t.Fatalf("间隔过后应放行并报告压下了 5 条：ok=%v n=%d", ok, n)
	}
}

// 后端连不上时，外面每连进来一次就是一条"转发连接失败"：WARN 必须限频，
// 否则约一千次匿名连接就能把只保留 1000 条的日志整个冲掉。
func TestDialFailureWarnIsThrottled(t *testing.T) {
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := dead.Addr().(*net.TCPAddr).Port
	_ = dead.Close() // 端口空出来：拨过去立刻被拒绝

	log := logx.New(logx.Options{})
	port := freePort(t)
	r := newRunner(config.ForwardRule{
		ID: "f1", Name: "t", Protocol: "tcp", Bind: "127.0.0.1", ListenPort: port,
		TargetHost: "127.0.0.1", TargetPort: deadPort,
	}, log, &connGate{})
	if err := r.start(); err != nil {
		t.Fatal(err)
	}
	defer r.stop()

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	const n = 5
	for i := 0; i < n; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
		_, _ = c.Read(make([]byte, 1)) // 等转发端拨号失败、把连接关掉
		_ = c.Close()
	}
	warns, debugs := 0, 0
	for _, e := range log.Recent(0) {
		if !strings.Contains(e.Message, "转发连接失败") {
			continue
		}
		switch strings.ToLower(e.Level) {
		case "warn":
			warns++
		case "debug":
			debugs++
		}
	}
	if warns != 1 {
		t.Fatalf("%d 次失败应只有 1 条 WARN，实际 %d 条（DEBUG %d 条）", n, warns, debugs)
	}
}

// 规则停下时，还在等后端握手的拨号要立刻放手，而不是让 stop() 陪它等满 dialTimeout。
func TestStopCancelsPendingDial(t *testing.T) {
	port := freePort(t)
	// 192.0.2.0/24 是文档保留段（TEST-NET-1）：有默认路由的机器上拨过去通常石沉大海，
	// 正好模拟一个不应答的后端；没有路由的机器上会立刻失败，测试退化为平凡通过。
	r := newRunner(config.ForwardRule{
		ID: "f1", Name: "t", Protocol: "tcp", Bind: "127.0.0.1", ListenPort: port,
		TargetHost: "192.0.2.1", TargetPort: 9,
	}, logx.New(logx.Options{}), &connGate{})
	if err := r.start(); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(300 * time.Millisecond) // 让 handleTCP 进入拨号
	start := time.Now()
	r.stop()
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("stop() 等了 %v：拨号没有随规则一起取消", d)
	}
}
