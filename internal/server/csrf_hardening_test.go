package server

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
	"time"
)

// 审计 S-07：sameOrigin 主机不分大小写；面板走 TLS 时 http:// 来源不算同源。
func TestSameOriginHardening(t *testing.T) {
	plain := httptest.NewRequest("POST", "http://panel.example.com:8080/api/x", nil)
	secure := httptest.NewRequest("POST", "https://panel.example.com/api/x", nil)
	if secure.TLS == nil {
		secure.TLS = &tls.ConnectionState{}
	}
	cases := []struct {
		name   string
		r      bool // true=secure
		origin string
		want   bool
	}{
		{"明文同源", false, "http://panel.example.com:8080", true},
		{"主机大小写不同", false, "http://Panel.Example.com:8080", true},
		{"端口不同", false, "http://panel.example.com:9090", false},
		{"TLS 面板 + https 来源", true, "https://panel.example.com", true},
		{"TLS 面板 + http 来源（协议降级）", true, "http://panel.example.com", false},
		{"别的主机", true, "https://evil.example.com", false},
	}
	for _, c := range cases {
		req := plain
		if c.r {
			req = secure
		}
		if got := sameOrigin(req, c.origin); got != c.want {
			t.Errorf("%s：sameOrigin(%q)=%v，期望 %v", c.name, c.origin, got, c.want)
		}
	}
}

// 审计 S-02：跨站拒绝日志每分钟最多逐条记 crossSiteLogBurst 条，翻篇时报告被压下的条数。
func TestCrossSiteLogThrottle(t *testing.T) {
	var th logThrottle
	now := time.Now()
	logged := 0
	for i := 0; i < 100; i++ {
		if _, ok := th.allow(now); ok {
			logged++
		}
	}
	if logged != crossSiteLogBurst {
		t.Fatalf("一分钟内应只记 %d 条，实际 %d", crossSiteLogBurst, logged)
	}
	prev, ok := th.allow(now.Add(61 * time.Second))
	if !ok || prev != 100-crossSiteLogBurst {
		t.Fatalf("新窗口第一条应放行并报告上一窗口压下 %d 条，实际 ok=%v prev=%d", 100-crossSiteLogBurst, ok, prev)
	}
}

// 审计 S-07：背景图只收站内上传或 https 外链。
func TestSafeBackgroundRef(t *testing.T) {
	ok := []string{"", "/uploads/bg-1.png", "https://img.example.com/a.jpg", "HTTPS://x.example/a.png"}
	bad := []string{"javascript:alert(1)", "data:image/png;base64,AAAA", "http://x.example/a.png",
		"/uploads/../config.json", `/uploads/a.png") ; x:url("`, "/uploads/a\b.png", "/uploads/a\nb.png", "/etc/passwd"}
	for _, v := range ok {
		if !safeBackgroundRef(v) {
			t.Errorf("应接受 %q", v)
		}
	}
	for _, v := range bad {
		if safeBackgroundRef(v) {
			t.Errorf("应拒绝 %q", v)
		}
	}
}

// 审计 N-02：失败满阈值后全局限速，但只减速不锁死；成功即清零。
func TestAccountThrottle(t *testing.T) {
	var a accountThrottle
	now := time.Now()
	for i := 0; i < accountFailThreshold; i++ {
		if ok, _ := a.allow(now); !ok {
			t.Fatalf("阈值内第 %d 次不应限速", i+1)
		}
		a.fail(now)
	}
	if ok, _ := a.allow(now); !ok {
		t.Fatal("满阈值后第一次仍应受理（随后开始按间隔限速）")
	}
	if ok, retry := a.allow(now.Add(time.Second)); ok || retry <= 0 {
		t.Fatalf("间隔内的第二次应 429 并给出重试秒数，ok=%v retry=%d", ok, retry)
	}
	if ok, _ := a.allow(now.Add(accountSpacing + time.Millisecond)); !ok {
		t.Fatal("过了间隔应再受理一次——是减速，不是锁死")
	}
	a.reset()
	if ok, _ := a.allow(now.Add(accountSpacing + 2*time.Millisecond)); !ok {
		t.Fatal("成功登录清零后不应再限速")
	}
	if ok, _ := a.allow(now.Add(accountSpacing + 3*time.Millisecond)); !ok {
		t.Fatal("清零后连续尝试不应被间隔卡住")
	}
}

// 审计 N-02：IPv6 按 /64 归桶，IPv4 原样。
func TestLimitIP(t *testing.T) {
	if got := limitIP("203.0.113.7"); got != "203.0.113.7" {
		t.Errorf("IPv4 应原样，实际 %q", got)
	}
	a, b := limitIP("2001:db8:1:2::1"), limitIP("2001:db8:1:2:ffff::9")
	if a != b || a != "2001:db8:1:2::/64" {
		t.Errorf("同一 /64 应归同一桶：%q %q", a, b)
	}
	if limitIP("2001:db8:1:3::1") == a {
		t.Error("不同 /64 不应同桶")
	}
}

// 审计 N-06：从 -version 输出取版本号，并判定是否降级。
func TestDowngradeDetection(t *testing.T) {
	if got := parseVersionOutput("Mantou Ver 1.0.11"); got != "1.0.11" {
		t.Fatalf("应取出 1.0.11，实际 %q", got)
	}
	if got := parseVersionOutput("something else"); got != "" {
		t.Fatalf("格式不符应返回空，实际 %q", got)
	}
	cases := []struct {
		cand, cur string
		want      bool
	}{
		{"1.0.10", "1.0.11", true},
		{"1.0.11", "1.0.11", false},
		{"1.0.12", "1.0.11", false},
		{"v1.0.9", "1.0.11", true},
		{"", "1.0.11", false},
		{"1.0.10", "", false},
	}
	for _, c := range cases {
		if got := isDowngrade(c.cand, c.cur); got != c.want {
			t.Errorf("isDowngrade(%q, %q)=%v，期望 %v", c.cand, c.cur, got, c.want)
		}
	}
}
