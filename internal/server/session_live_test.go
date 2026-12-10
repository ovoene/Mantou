package server

import (
	"path/filepath"
	"testing"
	"time"

	"mantou/internal/config"
	"mantou/internal/logx"
	"mantou/internal/modules/webservice"
)

// live 是反代去掉面板 Cookie 时用的判断（见 auth.StripPanelCookies）：只认本表里仍可用的会话，
// 而且只读——不能替会话保活。
func TestSessionRegistryLive(t *testing.T) {
	r := newSessionRegistry()
	t.Cleanup(r.close)

	if r.live("") || r.live("nope") {
		t.Fatal("空令牌与不在表里的令牌不应算活会话")
	}
	r.add("tok", "admin", time.Hour)
	if !r.live("tok") {
		t.Fatal("刚登录的会话应算活会话")
	}

	r.mu.Lock()
	e := r.entries[sessionKey("tok")]
	seen, active := e.lastSeenAt, e.lastActiveAt
	r.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	_ = r.live("tok")
	r.mu.Lock()
	if !e.lastSeenAt.Equal(seen) || !e.lastActiveAt.Equal(active) {
		r.mu.Unlock()
		t.Fatal("live 不应刷新会话的时间戳")
	}
	// 宽限已过：视为已失效。
	e.pendingDeleteAt = time.Now().Add(-time.Second)
	r.mu.Unlock()
	if r.live("tok") {
		t.Fatal("待删除宽限已过的会话不应算活会话")
	}

	r.add("old", "admin", time.Hour)
	r.mu.Lock()
	r.entries[sessionKey("old")].expiresAt = time.Now().Add(-time.Second)
	r.mu.Unlock()
	if r.live("old") {
		t.Fatal("已过绝对期限的会话不应算活会话")
	}
}

// server.New 必须把自己的会话表注入 Web 服务模块：反代凭它认出本机面板的会话。
func TestServerWiresPanelSessionCheckIntoWebService(t *testing.T) {
	manager := config.NewManager(filepath.Join(t.TempDir(), "config.json"))
	if err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	log := logx.New(logx.Options{})
	web := webservice.New(log)
	t.Cleanup(func() { _ = web.Close() })
	s := New(Deps{Config: manager, Log: log, Web: web})
	t.Cleanup(s.sessions.close)

	check := web.PanelSessionCheckForTest()
	if check == nil {
		t.Fatal("server.New 没有注入会话判断")
	}
	s.sessions.add("local-token", "admin", time.Hour)
	if !check("local-token") {
		t.Fatal("本机会话表里的令牌应被认出")
	}
	if check("other-panel-token") {
		t.Fatal("别处签发的令牌不应被认成本机会话")
	}
}
