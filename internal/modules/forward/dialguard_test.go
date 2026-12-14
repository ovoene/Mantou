package forward

import (
	"errors"
	"sync/atomic"
	"testing"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// 拨号闸看的是 DNS 解析**之后**的地址：目标写成一个解析到本机的域名
// （127.0.0.1.nip.io、本机 DDNS 域名、hosts 别名）也逃不过去。
// Control 回调拿到的 address 就是解析结果，所以直接用 IP 形式的地址驱动它即可。
func TestDialControlBlocksResolvedPanelPort(t *testing.T) {
	var panel atomic.Int64
	panel.Store(25666)
	r := newRunner(config.ForwardRule{Name: "r", TargetHost: "panel.example.test", TargetPort: 25666},
		logx.New(logx.Options{}), &connGate{})
	r.panelPort = &panel

	cases := []struct {
		addr    string
		blocked bool
	}{
		{"127.0.0.1:25666", true},
		{"[::1]:25666", true},
		{"127.0.0.1:8080", false}, // 本机其他端口：端口转发最常见的用法，不能误伤
		{"203.0.113.9:25666", false},
	}
	for _, tc := range cases {
		err := r.dialControl("tcp", tc.addr, nil)
		if got := errors.Is(err, ErrPanelPortTarget); got != tc.blocked {
			t.Errorf("dialControl(%s) blocked=%v, want %v (err=%v)", tc.addr, got, tc.blocked, err)
		}
	}

	// 面板端口变了，闸跟着变（Reload 只刷 Module.panelPort，不重建运行项）。
	panel.Store(30000)
	if err := r.dialControl("tcp", "127.0.0.1:25666", nil); err != nil {
		t.Fatalf("面板端口已改为 30000，旧端口不应再被拦：%v", err)
	}
}

// 未接上 Module（panelPort 为 nil）时不做检查，不 panic。
func TestDialControlNilPanelPort(t *testing.T) {
	r := newRunner(config.ForwardRule{Name: "r"}, logx.New(logx.Options{}), &connGate{})
	if err := r.dialControl("tcp", "127.0.0.1:25666", nil); err != nil {
		t.Fatal(err)
	}
}

// 审计 S-03：转发目标解析到链路本地（云元数据端点）时，无论端口、无论是否设了面板端口都拒绝。
func TestDialControlBlocksLinkLocal(t *testing.T) {
	r := newRunner(config.ForwardRule{Name: "r", TargetHost: "meta.example.test", TargetPort: 80},
		logx.New(logx.Options{}), &connGate{})
	for _, addr := range []string{"169.254.169.254:80", "[fe80::1]:80", "[fe80::1%eth0]:443"} {
		if err := r.dialControl("tcp", addr, nil); err == nil {
			t.Errorf("%s 应被拦下", addr)
		}
	}
	if err := r.dialControl("tcp", "192.168.1.10:8080", nil); err != nil {
		t.Errorf("内网目标不应被拦：%v", err)
	}
}
