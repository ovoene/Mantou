package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"mantou/internal/config"
	"mantou/internal/logx"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) count(sub string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Count(s.b.String(), sub)
}

// 面板经本机反向代理访问时（回环来源 + 代理头），入站防护实际失效，要告诉管理员；
// 告警限频，不随每个请求刷屏；直接访问或回环但没有代理头时不告警。
func TestFirewallWarnsOnLocalReverseProxy(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newTestFirewall(t, config.PanelFirewall{Enabled: true, Mode: config.FirewallModeLAN})
	buf := &syncBuf{}
	f.log = logx.New(logx.Options{FileWriter: buf})
	s := &Server{firewall: f}
	r := gin.New()
	r.Use(s.firewallGuard())
	r.GET("/x", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	do := func(remote string, proxied bool) {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.RemoteAddr = remote
		if proxied {
			req.Header.Set("X-Forwarded-For", "203.0.113.7")
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
	}
	const marker = "经本机反向代理"

	do("127.0.0.1:5000", false)
	do("192.168.1.10:5000", true)
	if n := buf.count(marker); n != 0 {
		t.Fatalf("没有经本机代理时不应告警，实际 %d 条", n)
	}
	for i := 0; i < 5; i++ {
		do("127.0.0.1:5000", true)
	}
	if n := buf.count(marker); n != 1 {
		t.Fatalf("应当恰好告警一次（限频），实际 %d 条", n)
	}
	// 过了限频间隔再来，会再告警一次。
	f.lastProxyWarn.Store(time.Now().Add(-localProxyWarnEvery - time.Minute).UnixNano())
	do("[::1]:5000", true)
	if n := buf.count(marker); n != 2 {
		t.Fatalf("限频间隔过后应再告警一次，实际 %d 条", n)
	}
}
