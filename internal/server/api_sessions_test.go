package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// callAsSession 以 token 的身份调用一个处理器（不经路由，直接调）。
func callAsSession(t *testing.T, s *Server, token, method, path, body string, h gin.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Request = newSchemeRequest(t, false, method, path, body)
	ctx.Request.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	ctx.Request.Header.Set("Content-Type", "application/json")
	h(ctx)
	return w
}

func listSessionsAs(t *testing.T, s *Server, token string) []sessionInfo {
	t.Helper()
	w := callAsSession(t, s, token, http.MethodGet, "/auth/sessions", "", s.handleListSessions)
	if w.Code != http.StatusOK {
		t.Fatalf("列出会话失败：%d %s", w.Code, w.Body.String())
	}
	var body struct {
		Data struct {
			Sessions []sessionInfo `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Data.Sessions
}

func TestListSessionsMarksCurrentAndCarriesMeta(t *testing.T) {
	s := newAuthTestServer(t)
	a := loginSession(t, s)
	b := loginSession(t, s)

	list := listSessionsAs(t, s, b)
	if len(list) != 2 {
		t.Fatalf("应有 2 条会话，得到 %d", len(list))
	}
	if !list[0].Current || list[1].Current {
		t.Fatalf("当前会话应排第一且只有它带 current：%+v", list)
	}
	for _, it := range list {
		if it.ID == "" || it.CreatedAt == 0 || it.ExpiresAt <= it.CreatedAt {
			t.Fatalf("会话信息不完整：%+v", it)
		}
		if it.LoginIP == "" {
			t.Fatalf("登录时应记下来源地址：%+v", it)
		}
		// 对外编号与令牌无关。
		if strings.Contains(a, it.ID) || strings.Contains(b, it.ID) || it.ID == sessionKey(a) || it.ID == sessionKey(b) {
			t.Fatal("会话编号不能由令牌推出")
		}
	}
	if list[0].ID == list[1].ID {
		t.Fatal("两条会话的编号相同")
	}
}

func TestRevokeSessionKicksOtherButNotSelf(t *testing.T) {
	s := newAuthTestServer(t)
	me := loginSession(t, s)
	other := loginSession(t, s)

	list := listSessionsAs(t, s, me)
	var otherID, myID string
	for _, it := range list {
		if it.Current {
			myID = it.ID
		} else {
			otherID = it.ID
		}
	}

	// 踢自己：拒绝（应走「退出登录」）。
	w := callAsSession(t, s, me, http.MethodPost, "/auth/sessions/revoke", `{"id":"`+myID+`"}`, s.handleRevokeSession)
	if w.Code != http.StatusBadRequest || !sessionAlive(t, s, me) {
		t.Fatalf("踢自己应被拒绝且会话仍有效：%d %s", w.Code, w.Body.String())
	}

	w = callAsSession(t, s, me, http.MethodPost, "/auth/sessions/revoke", `{"id":"`+otherID+`"}`, s.handleRevokeSession)
	if w.Code != http.StatusOK {
		t.Fatalf("踢下线失败：%d %s", w.Code, w.Body.String())
	}
	if sessionAlive(t, s, other) {
		t.Fatal("被踢的会话仍能通过鉴权")
	}
	if !sessionAlive(t, s, me) {
		t.Fatal("当前会话被连带踢掉了")
	}

	// 再踢一次：已不存在。
	w = callAsSession(t, s, me, http.MethodPost, "/auth/sessions/revoke", `{"id":"`+otherID+`"}`, s.handleRevokeSession)
	if w.Code != http.StatusNotFound {
		t.Fatalf("重复踢应返回 404，得到 %d", w.Code)
	}
	w = callAsSession(t, s, me, http.MethodPost, "/auth/sessions/revoke", `{}`, s.handleRevokeSession)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("缺编号应返回 400，得到 %d", w.Code)
	}
}

func TestRevokeOtherSessionsKeepsCurrent(t *testing.T) {
	s := newAuthTestServer(t)
	me := loginSession(t, s)
	o1 := loginSession(t, s)
	o2 := loginSession(t, s)

	w := callAsSession(t, s, me, http.MethodPost, "/auth/sessions/revoke-others", "", s.handleRevokeOtherSessions)
	if w.Code != http.StatusOK {
		t.Fatalf("注销其他设备失败：%d %s", w.Code, w.Body.String())
	}
	var body struct {
		Data struct {
			Revoked int `json:"revoked"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body.Data.Revoked != 2 {
		t.Fatalf("应注销 2 条，得到 %d", body.Data.Revoked)
	}
	if !sessionAlive(t, s, me) || sessionAlive(t, s, o1) || sessionAlive(t, s, o2) {
		t.Fatal("注销其他设备后：当前应保留、其他应全部失效")
	}
	if got := listSessionsAs(t, s, me); len(got) != 1 || !got[0].Current {
		t.Fatalf("剩下的应只有当前会话：%+v", got)
	}
}

func TestSessionListHidesDeadEntries(t *testing.T) {
	r := newSessionRegistry()
	defer r.close()
	r.addWithMeta("live", "admin", time.Hour, sessionMeta{IP: "192.168.1.5", UserAgent: "UA\x00\x1b[31m" + strings.Repeat("x", 1000)})
	r.add("expired", "admin", -time.Second)
	r.add("idle", "admin", time.Hour)
	r.mu.Lock()
	r.entries[sessionKey("idle")].lastActiveAt = time.Now().Add(-2 * time.Hour)
	r.mu.Unlock()

	list := r.list("", time.Hour)
	if len(list) != 1 {
		t.Fatalf("只应列出仍有效的 1 条，得到 %d：%+v", len(list), list)
	}
	ua := list[0].UserAgent
	if len([]rune(ua)) > sessionUAMax || strings.ContainsAny(ua, "\x00\x1b") {
		t.Fatalf("浏览器标识应截断并去掉控制字符：%q", ua)
	}

	r.noteIP("live", "10.0.0.9")
	if got := r.list("live", 0)[0]; got.LastIP != "10.0.0.9" || got.LoginIP != "192.168.1.5" || !got.Current {
		t.Fatalf("最近来源地址未更新：%+v", got)
	}
}
