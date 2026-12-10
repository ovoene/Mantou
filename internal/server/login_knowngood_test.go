package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"mantou/internal/config"
)

// floodGlobalGate 从一串不同地址打满失败，让全局限速进入"每 2 秒一次"的状态，
// 并把这一次的名额也用掉。
func floodGlobalGate(t *testing.T, s *Server) {
	t.Helper()
	for i := 0; i <= accountFailThreshold; i++ {
		postLogin(t, s, fmt.Sprintf("203.0.113.%d", i+1), testLoginUser, "wrong-password")
	}
	if w := postLogin(t, s, "203.0.113.200", testLoginUser, "wrong-password"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("前提不成立：全局限速此时应生效，实际 %d", w.Code)
	}
}

// 外面持续刷失败时，近期成功登录过的来源仍能登录；没见过的来源照样被限速。
func TestKnownGoodSourceBypassesGlobalThrottle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := newAuthTestServer(t)
	const admin = "198.51.100.10"
	if w := postLogin(t, s, admin, testLoginUser, testLoginPass); w.Code != http.StatusOK {
		t.Fatalf("管理员首次登录失败：%d %s", w.Code, w.Body.String())
	}

	floodGlobalGate(t, s)
	if w := postLogin(t, s, "203.0.113.201", testLoginUser, testLoginPass); w.Code != http.StatusTooManyRequests {
		t.Fatalf("没见过的来源应继续受全局限速，实际 %d", w.Code)
	}
	if w := postLogin(t, s, admin, testLoginUser, testLoginPass); w.Code != http.StatusOK {
		t.Fatalf("近期登录成功过的来源不应被全局限速挡住，实际 %d %s", w.Code, w.Body.String())
	}
}

// 经本机反向代理进来的成功登录不记为可信：那时对端恒为回环，记下等于放所有人过闸。
func TestLocalProxyLoginNotRemembered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := newAuthTestServer(t)
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Request = httptest.NewRequest(http.MethodPost, "http://panel.example.com/auth/login",
		strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, testLoginUser, testLoginPass)))
	ctx.Request.Header.Set("Content-Type", "application/json")
	ctx.Request.Header.Set("X-Forwarded-For", "203.0.113.9")
	ctx.Request.RemoteAddr = "127.0.0.1:40000"
	s.handleLogin(ctx)
	if w.Code != http.StatusOK {
		t.Fatalf("登录失败：%d", w.Code)
	}
	if s.knownGood.trusted("ip:127.0.0.1", time.Now()) {
		t.Fatal("经本机代理的回环来源不应被记为可信")
	}
}

func TestKnownGoodSourcesExpiryAndCap(t *testing.T) {
	var k knownGoodSources
	now := time.Now()
	k.remember("a", now)
	if !k.trusted("a", now.Add(knownGoodTTL-time.Minute)) {
		t.Fatal("有效期内应可信")
	}
	if k.trusted("a", now.Add(knownGoodTTL+time.Minute)) {
		t.Fatal("过期后不应再可信")
	}
	for i := 0; i < knownGoodMaxEntries; i++ {
		k.remember(fmt.Sprintf("k%d", i), now.Add(time.Duration(i)*time.Second))
	}
	k.remember("newest", now.Add(time.Hour))
	if len(k.seen) != knownGoodMaxEntries {
		t.Fatalf("条数应封顶在 %d，实际 %d", knownGoodMaxEntries, len(k.seen))
	}
	if k.trusted("k0", now) {
		t.Fatal("满了应淘汰最久没登录的那条")
	}
	if !k.trusted("newest", now.Add(time.Hour)) {
		t.Fatal("新记录应在表里")
	}
}

// 防火墙允许名单里的地址是管理员明确声明信任的，同样不受全局限速。
func TestAllowlistedSourceBypassesGlobalThrottle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := newAuthTestServer(t)
	s.firewall = newTestFirewall(t, config.PanelFirewall{
		Enabled: true, Mode: config.FirewallModeAll, AllowIPs: []string{"198.51.100.0/24"},
	})
	floodGlobalGate(t, s)
	if w := postLogin(t, s, "198.51.100.77", testLoginUser, testLoginPass); w.Code != http.StatusOK {
		t.Fatalf("允许名单里的来源不应被全局限速挡住，实际 %d", w.Code)
	}
}
