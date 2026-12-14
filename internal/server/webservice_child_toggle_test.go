package server

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"mantou/internal/config"
)

// 审计 L-01：子项开关与父项开关同一形状——回滚到切换前的值、只在启用时校验、找不到回 404。

func newChildToggleTestServer(t *testing.T, services ...config.WebService) (*config.Manager, http.Handler) {
	t.Helper()
	manager, _ := newToggleTestServer(t, services...)
	s := &Server{deps: Deps{Config: manager}}
	router := gin.New()
	router.POST("/webservices/:id/children/:cid/toggle", s.handleToggleWebServiceChild)
	return manager, router
}

func childEnabled(t *testing.T, m *config.Manager, pid, cid string) bool {
	t.Helper()
	for _, ws := range m.Get().WebServices {
		if ws.ID != pid {
			continue
		}
		for _, ch := range ws.Children {
			if ch.ID == cid {
				return ch.Enabled
			}
		}
	}
	t.Fatalf("找不到子项 %s/%s", pid, cid)
	return false
}

// 已经开着的子项再收到一次"启用"、而父项此刻校验不过：必须原样保持开着，
// 而不是被回滚成"关"并落盘（旧代码按 !req.Enabled 回滚）。
func TestToggleChildFailedEnableKeepsPreviousState(t *testing.T) {
	a := wsParent("ws-a", 8443, wsChild("a", true, "a.example.com"))
	b := wsParent("ws-b", 8443, wsChild("b", true, "b.example.com")) // 两个父项同端口：本身就是冲突
	manager, router := newChildToggleTestServer(t, a, b)

	w := performJSONRequest(router, http.MethodPost, "/webservices/ws-b/children/b/toggle", `{"enabled":true}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("父项校验不过时启用应当 400，实际 %d：%s", w.Code, w.Body.String())
	}
	if !childEnabled(t, manager, "ws-b", "b") {
		t.Fatal("校验失败把原本开着的子项写成了关闭")
	}
}

// 父项处在冲突状态时，子项也必须能单独关掉。
func TestToggleChildDisableAlwaysWorks(t *testing.T) {
	a := wsParent("ws-a", 8443, wsChild("a", true, "a.example.com"))
	b := wsParent("ws-b", 8443, wsChild("b", true, "b.example.com"))
	manager, router := newChildToggleTestServer(t, a, b)

	w := performJSONRequest(router, http.MethodPost, "/webservices/ws-b/children/b/toggle", `{"enabled":false}`)
	if w.Code != http.StatusOK {
		t.Fatalf("关掉子项必须永远走得通，实际 %d：%s", w.Code, w.Body.String())
	}
	if childEnabled(t, manager, "ws-b", "b") {
		t.Fatal("关闭没有落盘")
	}
}

func TestToggleChildUnknownID(t *testing.T) {
	_, router := newChildToggleTestServer(t, wsParent("ws-a", 8443, wsChild("a", true, "a.example.com")))
	for _, path := range []string{
		"/webservices/ws-a/children/nope/toggle",
		"/webservices/nope/children/a/toggle",
	} {
		if w := performJSONRequest(router, http.MethodPost, path, `{"enabled":true}`); w.Code != http.StatusNotFound {
			t.Fatalf("%s 应当 404，实际 %d：%s", path, w.Code, w.Body.String())
		}
	}
}
